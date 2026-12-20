const fs = require('node:fs');
const path = require('node:path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const {
  ApplicationCommandOptionType,
  AuditLogEvent,
  Client,
  ChannelType,
  EmbedBuilder,
  GatewayIntentBits,
  PermissionsBitField,
  REST,
  Routes,
} = require('discord.js');
const {
  LOG_CHANNEL_IDS,
  createLogEmbed,
  sendLog,
  startHealthServer,
  setupBotDirectory,
  toComponentsV2,
  patchInteractionResponses,
} = require('./bot-observability');

const token = process.env.SECURITY_DISCORD_TOKEN;
const clientId = process.env.SECURITY_CLIENT_ID;
const testGuildId = process.env.SECURITY_GUILD_ID;
const moderationBotClientId = process.env.MODERATION_CLIENT_ID;
if (!token || !clientId || !moderationBotClientId) {
  throw new Error('SECURITY_DISCORD_TOKEN, SECURITY_CLIENT_ID ve ticket kanallarını ayırt etmek için MODERATION_CLIENT_ID ortam değişkenleri zorunludur.');
}

const configPath = path.join(__dirname, 'security-config.json');
const defaultStatePath = path.join(__dirname, 'security-state.json');
const statePath = process.env.BOT_DATA_DIR
  ? path.join(path.resolve(process.env.BOT_DATA_DIR), 'security-state.json')
  : defaultStatePath;
if (statePath !== defaultStatePath) {
  const dataDirectory = path.dirname(statePath);
  try {
    fs.mkdirSync(dataDirectory, { recursive: true });
    fs.accessSync(dataDirectory, fs.constants.R_OK | fs.constants.W_OK);
    if (!fs.existsSync(statePath)) fs.copyFileSync(defaultStatePath, statePath);
  } catch (error) {
    if (error.code === 'EACCES' || error.code === 'EPERM') {
      throw new Error(
        `BOT_DATA_DIR yazılamıyor (${dataDirectory}). Render servisinde /var/data yoluna bağlı kalıcı disk olduğundan ve BOT_DATA_DIR=/var/data ayarlandığından emin olun. Asıl hata: ${error.message}`,
      );
    }
    throw error;
  }
}
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
state.quarantines ||= {};
state.histories ||= {};
state.roleReplacements ||= {};
state.channelReplacements ||= {};
state.whitelists ||= {};

const whitelistProtectionChoices = [
  { name: 'Kanal oluşturma', value: 'channelCreate' },
  { name: 'Kanal silme', value: 'channelDelete' },
  { name: 'Rol oluşturma', value: 'roleCreate' },
  { name: 'Rol silme', value: 'roleDelete' },
  { name: 'Rol düzenleme', value: 'roleUpdate' },
  { name: 'Üye rolü ekleme/silme', value: 'memberRoleChange' },
  { name: 'Üye atma (kick)', value: 'kick' },
  { name: 'Üye yasaklama (ban)', value: 'ban' },
  { name: 'Bot ekleme', value: 'botAdd' },
  { name: 'Sunucu adı/simgesi değiştirme', value: 'guildUpdate' },
  { name: 'Webhook oluşturma', value: 'webhookCreate' },
  { name: 'Hepsi', value: 'all' },
];

function whitelistCommand(name, targetName, targetType, description) {
  return {
    name,
    description,
    options: [
      {
        name: targetName,
        description: name === 'whitelist-add-role' ? 'Korunacak rol.' : 'Korunacak kullanıcı.',
        type: targetType,
        required: true,
      },
      {
        name: 'koruma',
        description: 'Whitelist’in geçerli olacağı koruma türü.',
        type: ApplicationCommandOptionType.String,
        required: true,
        choices: whitelistProtectionChoices,
      },
    ],
  };
}

const commands = [
  {
    name: 'karantina-kaldır',
    description: 'Karantinadaki üyenin önceki rollerini geri yükler.',
    options: [{
      name: 'kullanici',
      description: 'Karantinası kaldırılacak üye.',
      type: ApplicationCommandOptionType.User,
      required: true,
    }],
  },
  whitelistCommand(
    'whitelist-add-role',
    'rol',
    ApplicationCommandOptionType.Role,
    'Bir rolü seçilen güvenlik korumasından muaf tutar.',
  ),
  whitelistCommand(
    'whitelist-add-user',
    'kullanici',
    ApplicationCommandOptionType.User,
    'Bir kullanıcıyı seçilen güvenlik korumasından muaf tutar.',
  ),
];

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildModeration,
    GatewayIntentBits.GuildWebhooks,
  ],
});
client.on('interactionCreate', patchInteractionResponses);
setupBotDirectory(client, 'security', 'THS Security Bot');
const healthServer = startHealthServer('THS Security Bot');

const ignoredAuditActors = new Set();
const processedAuditEntries = new Set();

function saveState() {
  const temporaryPath = `${statePath}.tmp`;
  fs.writeFileSync(temporaryPath, JSON.stringify(state, null, 2));
  fs.renameSync(temporaryPath, statePath);
}

function quarantineKey(guildId, userId) {
  return `${guildId}:${userId}`;
}

function historyKey(guildId, userId, action) {
  return `${guildId}:${userId}:${action}`;
}

async function isWhitelisted(guild, executorId, action) {
  const whitelist = state.whitelists[guild.id];
  if (!whitelist) return false;
  const allowed = (values) => values?.includes('all') || values?.includes(action);
  if (allowed(whitelist.users?.[executorId])) return true;

  let member = guild.members.cache.get(executorId);
  if (!member) {
    try {
      member = await guild.members.fetch(executorId);
    } catch (error) {
      if (error.code !== 10007 && error.code !== 10013) {
        console.error(`Whitelist rolü denetlenemedi (${guild.id}/${executorId}):`, error);
      }
      return false;
    }
  }
  return member.roles.cache.some((role) => allowed(whitelist.roles?.[role.id]));
}

async function addWhitelistEntry(interaction) {
  const member = await interaction.guild.members.fetch(interaction.user.id);
  const canManage = interaction.memberPermissions?.has(PermissionsBitField.Flags.Administrator)
    || config.quarantineReleaseRoleIds.some((roleId) => member.roles.cache.has(roleId));
  if (!canManage) {
    await interaction.reply({
      embeds: [getBrandEmbed('YETKİ HATASI', 'Bu komut için Yönetici izni veya karantina yönetim rollerinden biri gerekir.', 0xff3838)],
      ephemeral: true,
    });
    return;
  }

  const isRoleCommand = interaction.commandName === 'whitelist-add-role';
  const target = isRoleCommand
    ? interaction.options.getRole('rol', true)
    : interaction.options.getUser('kullanici', true);
  const protection = interaction.options.getString('koruma', true);
  const whitelist = state.whitelists[interaction.guildId] ||= { users: {}, roles: {} };
  const collection = isRoleCommand ? whitelist.roles : whitelist.users;
  const entries = collection[target.id] ||= [];
  if (!entries.includes(protection)) entries.push(protection);
  saveState();

  const protectionLabel = whitelistProtectionChoices.find((choice) => choice.value === protection)?.name;
  await interaction.reply({
    embeds: [getBrandEmbed(
      'WHITELIST GÜNCELLENDİ',
      `${isRoleCommand ? 'Rol' : 'Kullanıcı'}: ${isRoleCommand ? `<@&${target.id}>` : `<@${target.id}>`}\nKoruma: ${protectionLabel}`,
      0x57f287,
    )],
    ephemeral: true,
  });
}

function getBrandEmbed(title, description, color = 0x176bff) {
  return new EmbedBuilder()
    .setColor(color)
    .setAuthor({ name: 'THA Turkish Armed Forces • Security' })
    .setTitle(title)
    .setDescription(description)
    .setTimestamp();
}

function reportSecurityError(label, error, context = '') {
  console.error(label, error);
  void sendLog(
    client,
    LOG_CHANNEL_IDS.errors,
    createLogEmbed(
      label,
      `${context ? `${context}\n` : ''}${error.message || String(error)}`,
      0xff3838,
    ),
    'Security Bot hata kaydı',
  );
}

async function sendCentralLog(embed) {
  const guild = client.guilds.cache.get(config.logGuildId);
  if (!guild) {
    reportSecurityError('Güvenlik log sunucusu botta bulunamadı', new Error(`Sunucu ID: ${config.logGuildId}`));
    return;
  }
  let channel;
  try {
    channel = guild.channels.cache.get(config.logChannelId)
      || await guild.channels.fetch(config.logChannelId);
  } catch (error) {
    reportSecurityError('Security log kanalı alınamadı', error, `Kanal ID: ${config.logChannelId}`);
    return;
  }
  if (!channel?.isTextBased() || typeof channel.send !== 'function') {
    reportSecurityError(
      'Güvenlik log kanalı metin kanalı değil',
      new Error(`Kanal ID: ${config.logChannelId}`),
    );
    return;
  }
  try {
    await channel.send(toComponentsV2({ embeds: [embed], allowedMentions: { parse: [] } }));
  } catch (error) {
    reportSecurityError('Security logu gönderilemedi', error, `Kanal ID: ${config.logChannelId}`);
  }
}

async function sendUserNotice(user, embed) {
  try {
    await user.send(toComponentsV2({ embeds: [embed], allowedMentions: { parse: [] } }));
  } catch (error) {
    console.error(`Security DM'i ${user.id} kullanıcısına gönderilemedi:`, error);
  }
}

function isSecurityBotActor(userId) {
  return !userId || userId === client.user?.id || ignoredAuditActors.has(userId);
}

async function findAuditEntry(guild, type, targetId) {
  for (let attempt = 0; attempt < 3; attempt += 1) {
    let auditLogs;
    try {
      auditLogs = await guild.fetchAuditLogs({ type, limit: 10 });
    } catch (error) {
      console.error(`${guild.name} sunucusunda audit log alınamadı (${type}):`, error);
      return null;
    }

    const now = Date.now();
    const entry = auditLogs.entries.find((candidate) =>
      candidate.targetId === targetId
        && candidate.executorId
        && !processedAuditEntries.has(candidate.id)
        && now - candidate.createdTimestamp >= 0
        && now - candidate.createdTimestamp < 20_000);
    if (entry) {
      processedAuditEntries.add(entry.id);
      if (processedAuditEntries.size > 2000) {
        const [firstEntryId] = processedAuditEntries;
        processedAuditEntries.delete(firstEntryId);
      }
      return entry;
    }
    if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 500));
  }
  return null;
}

function roleSnapshot(role) {
  return {
    id: role.id,
    name: role.name,
    colors: {
      primaryColor: role.colors.primaryColor,
      secondaryColor: role.colors.secondaryColor,
      tertiaryColor: role.colors.tertiaryColor,
    },
    permissions: role.permissions.bitfield.toString(),
    position: role.position,
    hoist: role.hoist,
    mentionable: role.mentionable,
    managed: role.managed,
    iconURL: role.iconURL({ extension: 'png', size: 256 }),
    unicodeEmoji: role.unicodeEmoji,
  };
}

function isTicketChannel(channel) {
  return channel.topic?.startsWith('ticket-option:')
    || channel.topic?.startsWith('experience-ticket:');
}

function isModerationBotTicketAction(channel, entry) {
  return entry.executorId === moderationBotClientId && isTicketChannel(channel);
}

function channelSnapshot(channel) {
  const snapshot = {
    id: channel.id,
    name: channel.name,
    type: channel.type,
    position: channel.position,
    parentId: channel.parentId,
    permissionOverwrites: [...channel.permissionOverwrites.cache.values()].map((overwrite) => ({
      id: overwrite.id,
      type: overwrite.type,
      allow: overwrite.allow.bitfield.toString(),
      deny: overwrite.deny.bitfield.toString(),
    })),
  };
  for (const property of [
    'topic',
    'nsfw',
    'rateLimitPerUser',
    'bitrate',
    'userLimit',
    'rtcRegion',
    'videoQualityMode',
    'defaultAutoArchiveDuration',
    'defaultThreadRateLimitPerUser',
    'defaultSortOrder',
    'defaultForumLayout',
  ]) {
    if (channel[property] !== undefined && channel[property] !== null) {
      snapshot[property] = channel[property];
    }
  }
  if (channel.defaultReactionEmoji) {
    snapshot.defaultReactionEmoji = {
      emojiId: channel.defaultReactionEmoji.emojiId,
      emojiName: channel.defaultReactionEmoji.emojiName,
    };
  }
  if (Array.isArray(channel.availableTags)) {
    snapshot.availableTags = channel.availableTags.map((tag) => ({
      name: tag.name,
      moderated: tag.moderated,
      emojiId: tag.emojiId,
      emojiName: tag.emojiName,
    }));
  }
  return snapshot;
}

async function restoreDeletedChannel(guild, snapshot) {
  const replacementKey = `${guild.id}:${snapshot.id}`;
  const replacementId = state.channelReplacements[replacementKey];
  const existing = guild.channels.cache.get(snapshot.id)
    || (replacementId ? guild.channels.cache.get(replacementId) : null);
  if (existing) return existing;

  const parentId = snapshot.parentId
    ? state.channelReplacements[`${guild.id}:${snapshot.parentId}`] || snapshot.parentId
    : null;
  const parent = parentId ? guild.channels.cache.get(parentId) : null;
  const options = {
    name: snapshot.name,
    type: snapshot.type,
    position: snapshot.position,
    permissionOverwrites: snapshot.permissionOverwrites,
    reason: 'Security Bot: silinen kanal geri oluşturuldu',
    ...(parent?.type === ChannelType.GuildCategory ? { parent: parent.id } : {}),
  };
  for (const property of [
    'topic',
    'nsfw',
    'rateLimitPerUser',
    'bitrate',
    'userLimit',
    'rtcRegion',
    'videoQualityMode',
    'defaultAutoArchiveDuration',
    'defaultThreadRateLimitPerUser',
    'defaultSortOrder',
    'defaultForumLayout',
    'defaultReactionEmoji',
    'availableTags',
  ]) {
    if (snapshot[property] !== undefined) options[property] = snapshot[property];
  }

  const channel = await guild.channels.create(options);
  state.channelReplacements[replacementKey] = channel.id;
  saveState();
  return channel;
}

async function imageBuffer(url) {
  if (!url) return null;
  const response = await fetch(url, { signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw new Error(`Görsel alınamadı (HTTP ${response.status}).`);
  return Buffer.from(await response.arrayBuffer());
}

async function restoreRole(guild, snapshot) {
  if (snapshot.managed) {
    throw new Error(`Yönetilen rol yeniden oluşturulamaz: ${snapshot.name}`);
  }
  const replacementId = state.roleReplacements[`${guild.id}:${snapshot.id}`];
  const existing = guild.roles.cache.get(snapshot.id)
    || (replacementId ? guild.roles.cache.get(replacementId) : null);
  const icon = await imageBuffer(snapshot.iconURL);
  const editOptions = {
    name: snapshot.name,
    colors: snapshot.colors,
    permissions: BigInt(snapshot.permissions),
    hoist: snapshot.hoist,
    mentionable: snapshot.mentionable,
    icon,
    unicodeEmoji: snapshot.unicodeEmoji,
    reason: 'Security Bot: şüpheli rol değişikliği geri alındı',
  };

  if (existing) {
    await existing.edit(editOptions);
    await existing.setPosition(snapshot.position);
    return existing;
  }
  const role = await guild.roles.create({
    ...editOptions,
    reason: 'Security Bot: silinen rol geri oluşturuldu',
  });
  await role.setPosition(snapshot.position);
  state.roleReplacements[`${guild.id}:${snapshot.id}`] = role.id;
  saveState();
  return role;
}

async function restoreMemberRoles(guild, userId, roleIds) {
  let member;
  try {
    member = await guild.members.fetch(userId);
  } catch (error) {
    if (error.code === 10007 || error.code === 10013) return false;
    throw error;
  }
  const botMember = guild.members.me;
  if (!botMember) throw new Error('Security Bot sunucu üyesi alınamadı.');
  const desiredRoleIds = roleIds.map((roleId) =>
    state.roleReplacements[`${guild.id}:${roleId}`] || roleId);
  const missingRoleIds = desiredRoleIds.filter((roleId) => !guild.roles.cache.has(roleId));
  if (missingRoleIds.length) {
    throw new Error(`Geri yüklenecek roller sunucuda bulunamadı: ${missingRoleIds.join(', ')}`);
  }
  const isAssignable = (roleId) => {
    const role = guild.roles.cache.get(roleId);
    return role && !role.managed && role.id !== guild.id
      && botMember.roles.highest.comparePositionTo(role) > 0;
  };
  const desiredAssignableRoleIds = new Set(desiredRoleIds.filter(isAssignable));
  const removableRoleIds = [...member.roles.cache.keys()]
    .filter((roleId) => roleId !== guild.id && isAssignable(roleId) && !desiredAssignableRoleIds.has(roleId));
  const missingAssignableRoleIds = [...desiredAssignableRoleIds]
    .filter((roleId) => !member.roles.cache.has(roleId));
  ignoredAuditActors.add(client.user.id);
  try {
    if (removableRoleIds.length) {
      await member.roles.remove(removableRoleIds, 'Security Bot: istenmeyen roller geri alındı');
    }
    if (missingAssignableRoleIds.length) {
      await member.roles.add(missingAssignableRoleIds, 'Security Bot: önceki roller geri yüklendi');
    }
  } finally {
    ignoredAuditActors.delete(client.user.id);
  }
  const failedRoleIds = desiredRoleIds.filter((roleId) => !member.roles.cache.has(roleId));
  if (failedRoleIds.length) {
    throw new Error(`Bazı roller geri verilemedi (bot rol sırası/managed roller): ${failedRoleIds.join(', ')}`);
  }
  return true;
}

async function rollbackMemberRoleChange(guild, record) {
  await restoreMemberRoles(guild, record.targetId, record.previousRoleIds);
}

async function rollbackRoleUpdate(guild, record) {
  await restoreRole(guild, record.role);
}

async function rollbackRoleDelete(guild, record) {
  await restoreRole(guild, record.role);
}

async function rollbackRoleCreate(guild, record) {
  const role = guild.roles.cache.get(record.roleId);
  if (role && !role.managed) {
    await role.delete('Security Bot: şüpheli rol oluşturma geri alındı');
  }
}

async function rollbackChannelCreate(guild, record) {
  const channel = guild.channels.cache.get(record.channelId);
  if (channel) {
    await channel.delete('Security Bot: şüpheli kanal oluşturma geri alındı');
  }
}

async function rollbackChannelDelete(guild, record) {
  await restoreDeletedChannel(guild, record.channel);
}

async function rollbackBan(guild, record) {
  try {
    await guild.members.unban(record.targetId, 'Security Bot: eşik aşımı nedeniyle ban geri alındı');
  } catch (error) {
    if (error.code !== 10026) throw error;
  }
}

async function rollbackGuildUpdate(guild, record) {
  const edit = {};
  if (record.name !== undefined) edit.name = record.name;
  if (record.iconURL !== undefined) edit.icon = await imageBuffer(record.iconURL);
  if (Object.keys(edit).length) {
    await guild.edit({ ...edit, reason: 'Security Bot: sunucu adı/simgesi geri alındı' });
  }
}

async function rollbackBotAdd(guild, record) {
  let member;
  try {
    member = await guild.members.fetch(record.targetId);
  } catch (error) {
    if (error.code === 10007 || error.code === 10013) return;
    throw error;
  }
  if (!member.user.bot) return;
  await member.kick('Security Bot: izinsiz bot ekleme geri alındı');
}

async function rollbackKick(guild, record) {
  const botMember = guild.members.me;
  const inviteChannel = [guild.systemChannel, ...guild.channels.cache.values()].find((channel) =>
    channel?.isTextBased()
      && channel.permissionsFor(botMember)?.has(PermissionsBitField.Flags.CreateInstantInvite));
  if (!inviteChannel) {
    await sendCentralLog(getBrandEmbed(
      'GÜVENLİK BİLDİRİMİ • KICK GERİ ALINAMADI',
      `Sunucu: ${guild.name}\nÜye: <@${record.targetId}>\nKick Discord tarafından otomatik geri alınamaz. Botun Davet Oluştur izni olan bir metin kanalını ayarlayın.`,
      0xffaa00,
    ));
    return;
  }
  try {
    const invite = await guild.invites.create(
      inviteChannel,
      { maxAge: 86400, maxUses: 1, unique: true, reason: 'Security Bot: kick edilen üyeye yeniden katılma bağlantısı' },
    );
    await sendCentralLog(getBrandEmbed(
      'GÜVENLİK BİLDİRİMİ • KICK GERİ ALINAMADI',
      `Sunucu: ${guild.name}\nÜye: <@${record.targetId}>\nKick Discord tarafından otomatik geri alınamaz. Tek kullanımlık davet: ${invite.url}`,
      0xffaa00,
    ));
  } catch (error) {
    console.error(`Kick daveti oluşturulamadı (${guild.id}/${record.targetId}):`, error);
    await sendCentralLog(getBrandEmbed(
      'GÜVENLİK BİLDİRİMİ • KICK GERİ ALINAMADI',
      `Sunucu: ${guild.name}\nÜye: <@${record.targetId}>\nKick Discord tarafından otomatik geri alınamaz ve davet bağlantısı oluşturulamadı. Botun Davet Oluştur iznini kontrol edin.`,
      0xffaa00,
    ));
  }
}

const rollbackHandlers = {
  memberRoleChange: rollbackMemberRoleChange,
  roleUpdate: rollbackRoleUpdate,
  roleDelete: rollbackRoleDelete,
  roleCreate: rollbackRoleCreate,
  channelCreate: rollbackChannelCreate,
  channelDelete: rollbackChannelDelete,
  ban: rollbackBan,
  guildUpdate: rollbackGuildUpdate,
  botAdd: rollbackBotAdd,
  kick: rollbackKick,
};

async function quarantineMember(guild, userId, reason) {
  const key = quarantineKey(guild.id, userId);
  if (state.quarantines[key]) return;

  let member;
  try {
    member = await guild.members.fetch(userId);
  } catch (error) {
    console.error(`Karantina uygulanacak üye alınamadı (${guild.id}/${userId}):`, error);
    return;
  }
  const botMember = guild.members.me;
  if (!botMember) {
    console.error(`Security Bot sunucu üyesi alınamadı (${guild.id}); karantina uygulanmadı.`);
    return;
  }

  const originalRoleIds = [...member.roles.cache.keys()].filter((roleId) => roleId !== guild.id);
  const manageableRoleIds = originalRoleIds.filter((roleId) => {
    const role = guild.roles.cache.get(roleId);
    return role && !role.managed && botMember.roles.highest.comparePositionTo(role) > 0;
  });
  state.quarantines[key] = {
    guildId: guild.id,
    userId,
    originalRoleIds,
    quarantinedAt: new Date().toISOString(),
    reason,
  };
  saveState();

  const removedRoles = [];
  const failedRoles = [];
  const getRoleName = async (roleId) => {
    const cachedRole = guild.roles.cache.get(roleId);
    if (cachedRole) return cachedRole.name;
    try {
      const role = await guild.roles.fetch(roleId);
      return role?.name || 'Silinmiş rol';
    } catch (error) {
      if (error.code !== 10011) {
        console.error(`Karantina bildirimi için rol adı alınamadı (${guild.id}/${roleId}):`, error);
      }
      return 'Silinmiş rol';
    }
  };
  ignoredAuditActors.add(client.user.id);
  try {
    for (const roleId of manageableRoleIds) {
      try {
        await member.roles.remove(roleId, `Security Bot karantinası: ${reason}`);
        removedRoles.push(roleId);
      } catch (error) {
        console.error(`Karantina rolü kaldırılamadı (${guild.id}/${userId}/${roleId}):`, error);
        failedRoles.push(roleId);
      }
    }
  } finally {
    ignoredAuditActors.delete(client.user.id);
  }

  const [removedRoleNames, failedRoleNames] = await Promise.all([
    Promise.all(removedRoles.map(getRoleName)),
    Promise.all(failedRoles.map(getRoleName)),
  ]);
  const embed = getBrandEmbed(
    'SECURITY BİLDİRİMİ • İŞLEM UYGULANDI',
    `Sunucu: ${guild.name}\nKarantinaya alınan: ${member.displayName} (${member.user.tag}, ${userId})\nKoruma: ${reason.startsWith('channelCreate') || reason.startsWith('channelDelete') ? 'Kanal Oluşturma/Silme Koruması' : 'Rol Güncelleme Koruması'}\nSebep: ${reason}\nUygulanan işlem: Karantina (${removedRoles.length} rol kaldırıldı${failedRoles.length ? `, ${failedRoles.length} rol kaldırılamadı` : ''})\nAlınan roller: ${removedRoleNames.join(', ') || 'Yok'}${failedRoles.length ? `\nKaldırılamayan roller: ${failedRoleNames.join(', ')}` : ''}`,
    0xff3838,
  );
  await Promise.all([
    sendUserNotice(member.user, embed),
    sendCentralLog(embed),
  ]);
}

async function releaseQuarantine(interaction) {
  const member = await interaction.guild.members.fetch(interaction.user.id);
  if (!config.quarantineReleaseRoleIds.some((roleId) => member.roles.cache.has(roleId))) {
    await interaction.reply({
      embeds: [getBrandEmbed('YETKİ HATASI', 'Bu komutu kullanma yetkin yok.', 0xff3838)],
      ephemeral: true,
    });
    return;
  }

  const targetUser = interaction.options.getUser('kullanici', true);
  const key = quarantineKey(interaction.guildId, targetUser.id);
  const quarantine = state.quarantines[key];
  if (!quarantine) {
    await interaction.reply({
      embeds: [getBrandEmbed('KARANTİNA BULUNAMADI', `${targetUser.tag} bu sunucuda karantinada değil.`, 0xffaa00)],
      ephemeral: true,
    });
    return;
  }
  if (quarantine.releasing) {
    await interaction.reply({
      embeds: [getBrandEmbed('İŞLEM SÜRÜYOR', `${targetUser.tag} için karantina kaldırma işlemi sürüyor.`, 0xffaa00)],
      ephemeral: true,
    });
    return;
  }

  await interaction.deferReply({ ephemeral: true });
  quarantine.releasing = true;
  saveState();
  let restored;
  try {
    restored = await restoreMemberRoles(interaction.guild, targetUser.id, quarantine.originalRoleIds);
  } catch (error) {
    quarantine.releasing = false;
    saveState();
    console.error(`Karantina rolleri geri yüklenemedi (${interaction.guildId}/${targetUser.id}):`, error);
    await interaction.editReply({
      embeds: [getBrandEmbed('İŞLEM BAŞARISIZ', 'Roller geri yüklenemedi. Botun rol sırasını ve izinlerini kontrol edin; karantina kaydı korundu.', 0xff3838)],
    });
    return;
  }
  if (!restored) {
    quarantine.releasing = false;
    saveState();
    await interaction.editReply({
      embeds: [getBrandEmbed('ÜYE SUNUCUDA DEĞİL', `${targetUser.tag} sunucuda bulunmuyor; roller geri yüklenemedi. Karantina kaydı korundu.`, 0xffaa00)],
    });
    return;
  }

  delete state.quarantines[key];
  saveState();
  const restoredEmbed = getBrandEmbed(
    'THA TURKISH ARMED FORCES • KARANTİNA KALDIRILDI',
    `Sunucu: ${interaction.guild.name}\nBu sunucudaki karantinan kaldırıldı.\nGeri verilen rol: ${quarantine.originalRoleIds.length}\nİşlemi yapan yetkili: ${interaction.user.tag} (${interaction.user.id})`,
    0x176bff,
  );
  await Promise.all([
    sendUserNotice(targetUser, restoredEmbed),
    sendCentralLog(restoredEmbed),
  ]);
  await interaction.editReply({
    embeds: [getBrandEmbed('KARANTİNA KALDIRILDI', `${targetUser.tag} için ${quarantine.originalRoleIds.length} rol geri verildi.`, 0x57f287)],
  });
}

async function triggerThreshold(guild, executorId, action, records, threshold, weight = 1) {
  if (await isWhitelisted(guild, executorId, action)) return false;
  const historyId = historyKey(guild.id, executorId, action);
  const now = Date.now();
  const isChannelAction = action === 'channelCreate' || action === 'channelDelete';
  const windowMs = isChannelAction
    ? config.channelActionWindowMs
    : action === 'memberRoleChange' ? config.roleChangeWindowMs : config.actionWindowMs;
  const history = (state.histories[historyId] || [])
    .filter((record) => now - record.at < windowMs);
  history.push({ at: now, weight, ...records });
  const totalWeight = history.reduce((total, record) => total + (record.weight || 1), 0);
  if (totalWeight < threshold) {
    state.histories[historyId] = history;
    saveState();
    return false;
  }

  delete state.histories[historyId];
  saveState();
  const handler = rollbackHandlers[action];
  if (handler) {
    const recordsToRollback = [...history].reverse();
    if (action === 'channelDelete') {
      recordsToRollback.sort((left, right) =>
        Number(right.channel.type === ChannelType.GuildCategory)
          - Number(left.channel.type === ChannelType.GuildCategory));
    }
    for (const record of recordsToRollback) {
      try {
        await handler(guild, record);
      } catch (error) {
        console.error(`Security geri alma başarısız (${action}, ${guild.id}):`, error);
      }
    }
  }
  await quarantineMember(
    guild,
    executorId,
    `${action} koruma eşiği aşıldı (${totalWeight}/${threshold}, ${Math.round(windowMs / 60000)} dk.)`,
  );
  return true;
}

async function immediatelyQuarantine(guild, executorId, reason, rollback, protection) {
  if (await isWhitelisted(guild, executorId, protection)) return;
  if (rollback) {
    try {
      await rollback();
    } catch (error) {
      console.error(`Security anlık geri alma başarısız (${guild.id}):`, error);
    }
  }
  await quarantineMember(guild, executorId, reason);
}

async function handleMemberRoleUpdate(oldMember, newMember) {
  const guild = newMember.guild;
  const userId = newMember.id;
  const quarantine = state.quarantines[quarantineKey(guild.id, userId)];
  const before = new Set(oldMember.roles.cache.keys());
  const added = [...newMember.roles.cache.keys()].filter((roleId) => roleId !== guild.id && !before.has(roleId));
  if (quarantine && !quarantine.releasing && added.length) {
    const entry = await findAuditEntry(guild, AuditLogEvent.MemberRoleUpdate, userId);
    await enforceQuarantineRoles(newMember, added, entry?.executorId);
    return;
  }
  const entry = await findAuditEntry(guild, AuditLogEvent.MemberRoleUpdate, userId);
  if (!entry || isSecurityBotActor(entry.executorId)) return;

  const snapshot = {
    targetId: userId,
    previousRoleIds: [...before].filter((roleId) => roleId !== guild.id),
  };
  const removed = [...before].filter((roleId) => roleId !== guild.id && !newMember.roles.cache.has(roleId));
  const changes = added.length + removed.length;
  if (!changes) return;
  await triggerThreshold(
    guild,
    entry.executorId,
    'memberRoleChange',
    snapshot,
    config.roleChangeThreshold,
    changes,
  );
}

async function enforceQuarantineRoles(member, roleIds, executorId = null) {
  const guild = member.guild;
  const botMember = guild.members.me;
  const removableRoleIds = roleIds.filter((roleId) => {
    const role = guild.roles.cache.get(roleId);
    return role && !role.managed && botMember?.roles.highest.comparePositionTo(role) > 0;
  });
  let removalError = null;
  if (removableRoleIds.length) {
    try {
      await member.roles.remove(removableRoleIds, 'Security Bot: karantinadaki üyeye rol verilemez');
    } catch (error) {
      removalError = error;
      console.error(`Karantinadaki üyeye eklenen roller kaldırılamadı (${guild.id}/${member.id}):`, error);
    }
  }
  await sendCentralLog(getBrandEmbed(
    removalError ? 'KARANTİNA İHLALİ • ROL GERİ ALINAMADI' : 'KARANTİNA İHLALİ ENGELLENDİ',
    `Sunucu: ${guild.name}\nKarantinadaki üye: <@${member.id}>\nİşlemi yapan: ${executorId ? `<@${executorId}>` : 'Belirlenemedi'}\nVerilmeye çalışılan roller: ${roleIds.map((roleId) => `<@&${roleId}>`).join(', ')}\nGeri alınan roller: ${removalError ? 'İşlem başarısız oldu.' : removableRoleIds.map((roleId) => `<@&${roleId}>`).join(', ') || 'Yok; bot rol sırası yetersiz olabilir.'}\nBotun rol sırasını ve izinlerini kontrol edin.`,
    removalError ? 0xff3838 : 0xffaa00,
  ));
}

async function handleRoleUpdate(oldRole, newRole) {
  const entry = await findAuditEntry(newRole.guild, AuditLogEvent.RoleUpdate, newRole.id);
  if (!entry || isSecurityBotActor(entry.executorId)) return;
  await triggerThreshold(
    newRole.guild,
    entry.executorId,
    'roleUpdate',
    { role: roleSnapshot(oldRole) },
    config.actionThreshold,
  );
}

async function handleRoleDelete(role) {
  const entry = await findAuditEntry(role.guild, AuditLogEvent.RoleDelete, role.id);
  if (!entry || isSecurityBotActor(entry.executorId)) return;
  await triggerThreshold(
    role.guild,
    entry.executorId,
    'roleDelete',
    { role: roleSnapshot(role) },
    config.actionThreshold,
  );
}

async function handleRoleCreate(role) {
  const entry = await findAuditEntry(role.guild, AuditLogEvent.RoleCreate, role.id);
  if (!entry || isSecurityBotActor(entry.executorId)) return;
  await triggerThreshold(
    role.guild,
    entry.executorId,
    'roleCreate',
    { roleId: role.id },
    config.actionThreshold,
  );
}

async function handleChannelCreate(channel) {
  const entry = await findAuditEntry(channel.guild, AuditLogEvent.ChannelCreate, channel.id);
  if (!entry || isSecurityBotActor(entry.executorId)
    || isModerationBotTicketAction(channel, entry)) return;
  await triggerThreshold(
    channel.guild,
    entry.executorId,
    'channelCreate',
    { channelId: channel.id },
    config.channelActionThreshold,
  );
}

async function handleChannelDelete(channel) {
  const snapshot = channelSnapshot(channel);
  const entry = await findAuditEntry(channel.guild, AuditLogEvent.ChannelDelete, channel.id);
  if (!entry || isSecurityBotActor(entry.executorId)
    || isModerationBotTicketAction(channel, entry)) return;
  await triggerThreshold(
    channel.guild,
    entry.executorId,
    'channelDelete',
    { channel: snapshot },
    config.channelActionThreshold,
  );
}

async function handleMemberRemove(member) {
  const guild = member.guild;
  const kickEntry = await findAuditEntry(guild, AuditLogEvent.MemberKick, member.id);
  if (kickEntry && !isSecurityBotActor(kickEntry.executorId)) {
    await triggerThreshold(guild, kickEntry.executorId, 'kick', { targetId: member.id }, config.actionThreshold);
  }
}

async function handleGuildBanAdd(ban) {
  const entry = await findAuditEntry(ban.guild, AuditLogEvent.MemberBanAdd, ban.user.id);
  if (!entry || isSecurityBotActor(entry.executorId)) return;
  await triggerThreshold(ban.guild, entry.executorId, 'ban', { targetId: ban.user.id }, config.actionThreshold);
}

async function handleBotJoin(member) {
  if (member.id === client.user?.id) return;
  if (!member.user.bot) {
    const quarantine = state.quarantines[quarantineKey(member.guild.id, member.id)];
    if (quarantine && !quarantine.releasing) {
      const roleIds = [...member.roles.cache.keys()].filter((roleId) => roleId !== member.guild.id);
      if (roleIds.length) await enforceQuarantineRoles(member, roleIds);
    }
    return;
  }
  const entry = await findAuditEntry(member.guild, AuditLogEvent.BotAdd, member.id);
  if (!entry || isSecurityBotActor(entry.executorId)) return;
  await immediatelyQuarantine(
    member.guild,
    entry.executorId,
    `İzinsiz bot ekleme denemesi (${member.user.tag})`,
    () => rollbackBotAdd(member.guild, { targetId: member.id }),
    'botAdd',
  );
}

async function handleWebhookUpdate(channel) {
  let entry;
  let webhooks;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      webhooks = await channel.guild.fetchWebhooks();
      const logs = await channel.guild.fetchAuditLogs({ type: AuditLogEvent.WebhookCreate, limit: 10 });
      entry = logs.entries.find((candidate) => {
        const webhook = candidate.targetId ? webhooks.get(candidate.targetId) : null;
        return webhook?.channelId === channel.id
          && candidate.executorId
          && !processedAuditEntries.has(candidate.id)
          && Date.now() - candidate.createdTimestamp >= 0
          && Date.now() - candidate.createdTimestamp < 20_000;
      });
    } catch (error) {
      console.error(`Webhook denetimi başarısız (${channel.guild.id}/${channel.id}):`, error);
      return;
    }
    if (entry) break;
    if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 500));
  }
  if (!entry || isSecurityBotActor(entry.executorId)) return;
  processedAuditEntries.add(entry.id);
  await immediatelyQuarantine(
    channel.guild,
    entry.executorId,
    'İzinsiz webhook oluşturma',
    async () => {
      const webhook = webhooks.get(entry.targetId);
      if (webhook) {
        await webhook.delete('Security Bot: izinsiz webhook oluşturma geri alındı');
      }
    },
    'webhookCreate',
  );
}

async function handleGuildUpdate(oldGuild, newGuild) {
  const nameChanged = oldGuild.name !== newGuild.name;
  const iconChanged = oldGuild.icon !== newGuild.icon;
  if (!nameChanged && !iconChanged) return;

  const entry = await findAuditEntry(newGuild, AuditLogEvent.GuildUpdate, newGuild.id);
  if (!entry || isSecurityBotActor(entry.executorId)) return;
  const snapshot = {
    ...(nameChanged ? { name: oldGuild.name } : {}),
    ...(iconChanged ? { iconURL: oldGuild.iconURL({ extension: 'png', size: 1024 }) } : {}),
  };
  await immediatelyQuarantine(
    newGuild,
    entry.executorId,
    'Sunucu adı veya simgesi değiştirme girişimi',
    () => rollbackGuildUpdate(newGuild, snapshot),
    'guildUpdate',
  );
}

client.once('ready', async () => {
  console.log(`Security Bot giriş yaptı: ${client.user.tag}`);
  void sendLog(
    client,
    LOG_CHANNEL_IDS.errors,
    createLogEmbed('✅ THS Security Bot çevrimiçi', `Bot kimliği: ${client.user.id}`, 0x57f287),
    'Security Bot başlangıç kaydı',
  );
  const rest = new REST({ version: '10' }).setToken(token);
  const route = testGuildId
    ? Routes.applicationGuildCommands(clientId, testGuildId)
    : Routes.applicationCommands(clientId);
  try {
    await rest.put(route, { body: commands });
    console.log(`/${commands[0].name} komutu kaydedildi${testGuildId ? ` (${testGuildId})` : ' (global)'}.`);
  } catch (error) {
    console.error('Security slash komutu kaydedilemedi:', error);
    void sendLog(
      client,
      LOG_CHANNEL_IDS.errors,
      createLogEmbed('Security slash komutu kaydedilemedi', error.message || String(error), 0xff3838),
      'Security komut kaydı hatası',
    );
  }
});

client.on('guildMemberUpdate', (oldMember, newMember) => {
  handleMemberRoleUpdate(oldMember, newMember).catch((error) =>
    reportSecurityError(`Rol değişikliği incelenemedi (${newMember.guild.id}/${newMember.id})`, error));
});
client.on('roleUpdate', (oldRole, newRole) => {
  handleRoleUpdate(oldRole, newRole).catch((error) =>
    reportSecurityError(`Rol güncellemesi incelenemedi (${newRole.guild.id}/${newRole.id})`, error));
});
client.on('roleDelete', (role) => {
  handleRoleDelete(role).catch((error) =>
    reportSecurityError(`Rol silme olayı incelenemedi (${role.guild.id}/${role.id})`, error));
});
client.on('roleCreate', (role) => {
  handleRoleCreate(role).catch((error) =>
    reportSecurityError(`Rol oluşturma olayı incelenemedi (${role.guild.id}/${role.id})`, error));
});
client.on('channelCreate', (channel) => {
  handleChannelCreate(channel).catch((error) =>
    reportSecurityError(`Kanal oluşturma olayı incelenemedi (${channel.guild.id}/${channel.id})`, error));
});
client.on('channelDelete', (channel) => {
  handleChannelDelete(channel).catch((error) =>
    reportSecurityError(`Kanal silme olayı incelenemedi (${channel.guild.id}/${channel.id})`, error));
});
client.on('guildMemberRemove', (member) => {
  handleMemberRemove(member).catch((error) =>
    reportSecurityError(`Üye çıkarma olayı incelenemedi (${member.guild.id}/${member.id})`, error));
});
client.on('guildBanAdd', (ban) => {
  handleGuildBanAdd(ban).catch((error) =>
    reportSecurityError(`Ban olayı incelenemedi (${ban.guild.id}/${ban.user.id})`, error));
});
client.on('guildMemberAdd', (member) => {
  handleBotJoin(member).catch((error) =>
    reportSecurityError(`Bot ekleme olayı incelenemedi (${member.guild.id}/${member.id})`, error));
});
client.on('webhookUpdate', (channel) => {
  handleWebhookUpdate(channel).catch((error) =>
    reportSecurityError(`Webhook olayı incelenemedi (${channel.guild.id}/${channel.id})`, error));
});
client.on('guildUpdate', (oldGuild, newGuild) => {
  handleGuildUpdate(oldGuild, newGuild).catch((error) =>
    reportSecurityError(`Sunucu güncellemesi incelenemedi (${newGuild.id})`, error));
});

client.on('interactionCreate', async (interaction) => {
  if (!interaction.isChatInputCommand()) return;
  const commandName = interaction.commandName;
  if (!['karantina-kaldır', 'whitelist-add-role', 'whitelist-add-user'].includes(commandName)) return;
  void sendLog(
    client,
    LOG_CHANNEL_IDS.commands,
    createLogEmbed(
      'THS Security Bot komut kullanımı',
      [
        `Komut: \`/${interaction.commandName}\``,
        `Kullanan: ${interaction.user.tag} (${interaction.user.id})`,
        `Sunucu: ${interaction.guild?.name || 'DM'} (${interaction.guildId || 'yok'})`,
        `Kanal: ${interaction.channelId || 'yok'}`,
      ].join('\n'),
    ),
    'Security komutu kaydı',
  );
  if (!interaction.inGuild() || !interaction.guild) {
    await interaction.reply({
      embeds: [getBrandEmbed('SUNUCU GEREKLİ', 'Bu komut yalnızca sunucuda kullanılabilir.', 0xff3838)],
      ephemeral: true,
    });
    return;
  }
  try {
    if (commandName === 'whitelist-add-role' || commandName === 'whitelist-add-user') {
      await addWhitelistEntry(interaction);
    } else {
      await releaseQuarantine(interaction);
    }
  } catch (error) {
    console.error(`/${commandName} komutu başarısız (${interaction.guildId}):`, error);
    void sendLog(
      client,
      LOG_CHANNEL_IDS.errors,
      createLogEmbed(`/${commandName} komutu başarısız`, `Kullanıcı: ${interaction.user.tag} (${interaction.user.id})\nSunucu: ${interaction.guild?.name || 'bilinmiyor'} (${interaction.guildId})\nHata: ${error.message || String(error)}`, 0xff3838),
      'Security komutu hata kaydı',
    );
    const response = {
      embeds: [getBrandEmbed('İŞLEM BAŞARISIZ', 'Komut tamamlanamadı. Bot kayıtlarını ve izinlerini kontrol edin.', 0xff3838)],
      ephemeral: true,
    };
    if (interaction.deferred || interaction.replied) {
      await interaction.followUp(response).catch((replyError) => console.error('Güvenlik hata yanıtı gönderilemedi:', replyError));
    } else {
      await interaction.reply(response).catch((replyError) => console.error('Güvenlik hata yanıtı gönderilemedi:', replyError));
    }
  }
});

client.on('error', (error) => {
  console.error('Security Discord istemcisi hatası:', error);
  void sendLog(
    client,
    LOG_CHANNEL_IDS.errors,
    createLogEmbed('Security Discord istemcisi hatası', error.message || String(error), 0xff3838),
    'Security Discord istemcisi hata kaydı',
  );
});
client.login(token).catch((error) => {
  console.error('Security Bot giriş yapamadı:', error);
  healthServer.close(() => {
    process.exitCode = 1;
  });
});
