const fs = require('node:fs');
const { createServer } = require('node:http');
const path = require('node:path');
const {
  ChannelType,
  ContainerBuilder,
  EmbedBuilder,
  MediaGalleryBuilder,
  MediaGalleryItemBuilder,
  MessageFlags,
  PermissionsBitField,
  SectionBuilder,
  TextDisplayBuilder,
  ThumbnailBuilder,
} = require('discord.js');

const LOG_GUILD_ID = '1583586428498088098';
const BOT_DIRECTORY_CHANNEL_ID = '1583587526474473482';
const LOG_CHANNEL_IDS = {
  commands: '1583586734938259507',
  moderation: '1583586816215486585',
  approvals: '1583586905545510994',
  errors: '1583586977628823663',
};
const dataDirectory = process.env.BOT_DATA_DIR
  ? path.resolve(process.env.BOT_DATA_DIR)
  : path.join(__dirname, 'data');

function startHealthServer(serviceName) {
  const port = Number.parseInt(process.env.PORT || '3000', 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Geçersiz PORT değeri: ${process.env.PORT}`);
  }
  const server = createServer((request, response) => {
    if (request.method === 'GET' && (request.url === '/' || request.url === '/healthz')) {
      response.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
      response.end(`${serviceName} OK`);
      return;
    }
    response.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('Not Found');
  });
  server.on('error', (error) => console.error(`${serviceName} health server error:`, error));
  server.listen(port, '0.0.0.0', () => {
    console.log(`${serviceName} health server listening on port ${port}.`);
  });
  return server;
}

function createLogEmbed(title, description, color = 0x5865f2) {
  return new EmbedBuilder()
    .setColor(color)
    .setTitle(title)
    .setDescription(description.slice(0, 4000))
    .setTimestamp();
}

function splitComponentText(value, maxLength = 3900) {
  const chunks = [];
  let remaining = value;
  while (remaining.length > maxLength) {
    let splitAt = remaining.lastIndexOf('\n', maxLength);
    if (splitAt < maxLength / 2) splitAt = maxLength;
    chunks.push(remaining.slice(0, splitAt));
    remaining = remaining.slice(splitAt).replace(/^\n/, '');
  }
  if (remaining) chunks.push(remaining);
  return chunks;
}

function embedToContainer(embed) {
  const data = typeof embed.toJSON === 'function' ? embed.toJSON() : embed;
  const sections = [];
  if (data.author?.name) sections.push(`*${data.author.name}*`);
  if (data.title) {
    sections.push(data.url ? `## [${data.title}](${data.url})` : `## ${data.title}`);
  }
  if (data.description) sections.push(data.description);
  for (const field of data.fields || []) {
    sections.push(`**${field.name}**\n${field.value}`);
  }
  if (data.footer?.text) sections.push(`-# ${data.footer.text}`);
  if (data.timestamp) sections.push(`-# <t:${Math.floor(new Date(data.timestamp).getTime() / 1000)}:f>`);

  const chunks = splitComponentText(sections.join('\n\n') || '\u200b');
  const container = new ContainerBuilder();
  if (data.color !== undefined) container.setAccentColor(data.color);
  if (data.thumbnail?.url) {
    container.addSectionComponents(
      new SectionBuilder()
        .addTextDisplayComponents(new TextDisplayBuilder().setContent(chunks.shift()))
        .setThumbnailAccessory(new ThumbnailBuilder().setURL(data.thumbnail.url)),
    );
  } else {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(chunks.shift()));
  }
  for (const chunk of chunks) {
    container.addTextDisplayComponents(new TextDisplayBuilder().setContent(chunk));
  }
  if (data.image?.url) {
    container.addMediaGalleryComponents(
      new MediaGalleryBuilder().addItems(
        new MediaGalleryItemBuilder().setURL(data.image.url).setDescription(data.title || 'Görsel'),
      ),
    );
  }
  return container;
}

function toComponentsV2(payload) {
  if (!payload || !Array.isArray(payload.embeds) || !payload.embeds.length) return payload;
  const components = [];
  if (payload.content) {
    for (const chunk of splitComponentText(String(payload.content))) {
      components.push(new TextDisplayBuilder().setContent(chunk));
    }
  }
  components.push(...payload.embeds.map(embedToContainer), ...(payload.components || []));
  const suppliedFlags = typeof payload.flags === 'number'
    ? payload.flags
    : payload.flags?.bitfield || 0;
  const flags = suppliedFlags | MessageFlags.IsComponentsV2
    | (payload.ephemeral ? MessageFlags.Ephemeral : 0);
  const converted = { ...payload, components, flags };
  delete converted.content;
  delete converted.embeds;
  delete converted.ephemeral;
  return converted;
}

const patchedMethods = Symbol.for('ths.componentsV2.patchedMethods');

function patchPayloadMethods(target, methodNames) {
  if (!target) return;
  const patched = target[patchedMethods] || new Set();
  for (const methodName of methodNames) {
    if (patched.has(methodName) || typeof target[methodName] !== 'function') continue;
    const original = target[methodName];
    target[methodName] = function sendComponentsV2(options, ...args) {
      return original.call(this, toComponentsV2(options), ...args);
    };
    patched.add(methodName);
  }
  target[patchedMethods] = patched;
}

function patchMessageResponses(message) {
  if (!message) return;
  patchPayloadMethods(message, ['reply', 'edit']);
  patchPayloadMethods(message.channel, ['send']);
}

function patchInteractionResponses(interaction) {
  patchPayloadMethods(interaction, ['reply', 'editReply', 'followUp', 'update']);
  patchMessageResponses(interaction.message);
  patchPayloadMethods(interaction.channel, ['send']);
  patchPayloadMethods(interaction.user, ['send']);
  for (const guild of interaction.client.guilds.cache.values()) {
    for (const channel of guild.channels.cache.values()) {
      patchPayloadMethods(channel, ['send']);
    }
  }
}

async function sendLog(client, channelId, embed, label) {
  try {
    const guild = client.guilds.cache.get(LOG_GUILD_ID);
    if (!guild) throw new Error(`Log sunucusu botta bulunamadı: ${LOG_GUILD_ID}`);
    const channel = guild.channels.cache.get(channelId) || await guild.channels.fetch(channelId);
    if (!channel?.isTextBased() || typeof channel.send !== 'function') {
      throw new Error(`Log kanalı metin kanalı değil: ${channelId}`);
    }
    await channel.send(toComponentsV2({ embeds: [embed], allowedMentions: { parse: [] } }));
  } catch (error) {
    console.error(`${label} merkezi log kanalına gönderilemedi (${channelId}):`, error);
  }
}

function loadDirectoryState(botKey) {
  const statePath = path.join(dataDirectory, `bot-directory-${botKey}.json`);
  try {
    return { statePath, state: JSON.parse(fs.readFileSync(statePath, 'utf8')) };
  } catch (error) {
    if (error.code === 'ENOENT') return { statePath, state: { messageId: null, inviteCodes: {} } };
    throw error;
  }
}

function saveDirectoryState(statePath, state) {
  fs.mkdirSync(path.dirname(statePath), { recursive: true });
  const temporaryPath = `${statePath}.tmp`;
  fs.writeFileSync(temporaryPath, JSON.stringify(state, null, 2));
  fs.renameSync(temporaryPath, statePath);
}

function escapeMarkdown(value) {
  return value.replace(/([\\`*_{}\[\]()<>#+\-.!|~])/g, '\\$1').replace(/@/g, '@\u200b');
}

async function getOrCreateInvite(client, guild, state, statePath) {
  const storedCode = state.inviteCodes[guild.id];
  if (storedCode) {
    try {
      const invite = await client.fetchInvite(storedCode);
      if (invite.guild?.id === guild.id) return invite.url;
    } catch (error) {
      if (![10006, 10007, 10026].includes(error.code)) {
        console.error(`Davet bağlantısı doğrulanamadı (${guild.id}):`, error);
      }
    }
    delete state.inviteCodes[guild.id];
    saveDirectoryState(statePath, state);
  }

  const botMember = guild.members.me;
  if (!botMember) return null;
  const inviteChannel = guild.channels.cache.find((channel) =>
    [ChannelType.GuildText, ChannelType.GuildAnnouncement].includes(channel.type)
      && channel.permissionsFor(botMember)?.has(PermissionsBitField.Flags.CreateInstantInvite)
      && channel.permissionsFor(guild.roles.everyone)?.has(PermissionsBitField.Flags.ViewChannel));
  if (!inviteChannel) return null;

  try {
    const invite = await inviteChannel.createInvite({
      maxAge: 0,
      maxUses: 0,
      unique: true,
      reason: 'Bot sunucuları dizini için kalıcı davet bağlantısı',
    });
    state.inviteCodes[guild.id] = invite.code;
    saveDirectoryState(statePath, state);
    return invite.url;
  } catch (error) {
    console.error(`Sunucu davet bağlantısı oluşturulamadı (${guild.id}):`, error);
    return null;
  }
}

async function updateBotDirectory(client, botKey, botName) {
  const { statePath, state } = loadDirectoryState(botKey);
  state.inviteCodes ||= {};
  const centralGuild = client.guilds.cache.get(LOG_GUILD_ID);
  if (!centralGuild) throw new Error(`Bot dizin sunucusu botta bulunamadı: ${LOG_GUILD_ID}`);
  const channel = centralGuild.channels.cache.get(BOT_DIRECTORY_CHANNEL_ID)
    || await centralGuild.channels.fetch(BOT_DIRECTORY_CHANNEL_ID);
  if (!channel?.isTextBased() || typeof channel.send !== 'function') {
    throw new Error(`Bot sunucuları kanalı metin kanalı değil: ${BOT_DIRECTORY_CHANNEL_ID}`);
  }

  const lines = [];
  for (const guild of client.guilds.cache.values()) {
    const inviteUrl = await getOrCreateInvite(client, guild, state, statePath);
    const inviteText = inviteUrl
      ? `[Davet bağlantısı](${inviteUrl})`
      : 'Davet bağlantısı oluşturulamadı (kanal iznini kontrol edin).';
    lines.push(`**${escapeMarkdown(guild.name)}** • ${guild.memberCount ?? 'Üye sayısı bilinmiyor'} üye\n${inviteText}`);
  }

  const pages = [];
  let page = [];
  let length = 0;
  for (const line of lines.length ? lines : ['Bot şu anda hiçbir sunucuda bulunmuyor.']) {
    if (page.length && length + line.length + 2 > 3800) {
      pages.push(page.join('\n\n'));
      page = [];
      length = 0;
    }
    page.push(line);
    length += line.length + 2;
  }
  if (page.length) pages.push(page.join('\n\n'));

  const embeds = pages.map((description, index) => new EmbedBuilder()
    .setColor(0x5865f2)
    .setTitle(`${botName} • Sunucular${pages.length > 1 ? ` (${index + 1}/${pages.length})` : ''}`)
    .setDescription(description)
    .setFooter({ text: `Toplam sunucu: ${client.guilds.cache.size}` })
    .setTimestamp());

  let message = null;
  if (state.messageId) {
    try {
      message = await channel.messages.fetch(state.messageId);
    } catch (error) {
      if (error.code !== 10008) throw error;
      state.messageId = null;
    }
  }
  if (message) {
    await message.edit(toComponentsV2({ embeds, allowedMentions: { parse: [] } }));
  } else {
    message = await channel.send(toComponentsV2({ embeds, allowedMentions: { parse: [] } }));
    state.messageId = message.id;
  }
  saveDirectoryState(statePath, state);
}

function setupBotDirectory(client, botKey, botName) {
  let queue = Promise.resolve();
  const refresh = () => {
    queue = queue.then(() => updateBotDirectory(client, botKey, botName)).catch((error) => {
      console.error(`${botName} sunucu listesi güncellenemedi:`, error);
      return sendLog(
        client,
        LOG_CHANNEL_IDS.errors,
        createLogEmbed(`${botName} sunucu listesi güncellenemedi`, error.message || String(error), 0xff3838),
        'Bot sunucuları listesi hatası',
      );
    });
  };
  client.once('ready', refresh);
  client.on('guildCreate', refresh);
  client.on('guildDelete', refresh);
}

module.exports = {
  LOG_CHANNEL_IDS,
  createLogEmbed,
  toComponentsV2,
  patchInteractionResponses,
  patchMessageResponses,
  sendLog,
  startHealthServer,
  setupBotDirectory,
};
