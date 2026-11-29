#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();

function read(file) {
  return fs.readFileSync(path.join(ROOT, file), 'utf8').replace(/\r\n?/g, '\n');
}

function normalizeGeneratedContent(text) {
  const normalizedNewlines = text.replace(/\r\n?/g, '\n');
  // Keep exactly one trailing newline to avoid churn from accidental blank lines.
  return normalizedNewlines.replace(/\n*$/, '\n');
}

function writeIfChanged(file, content) {
  const abs = path.join(ROOT, file);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  const next = normalizeGeneratedContent(content);
  const prev = fs.existsSync(abs)
    ? normalizeGeneratedContent(fs.readFileSync(abs, 'utf8'))
    : null;
  if (prev !== next) {
    fs.writeFileSync(abs, next);
    return true;
  }
  return false;
}

function parseBuiltinTools() {
  const toolsDir = path.join(ROOT, 'crates/microclaw/src/engine/tools');
  const files = fs
    .readdirSync(toolsDir)
    .filter((f) => f.endsWith('.rs'))
    .map((f) => path.join(toolsDir, f));
  const names = new Set();
  const re = /fn\s+name\s*\(\s*&self\s*\)\s*->\s*&str\s*\{\s*"([^"]+)"\s*\}/g;
  for (const file of files) {
    const text = fs.readFileSync(file, 'utf8');
    let m;
    while ((m = re.exec(text)) !== null) {
      names.add(m[1]);
    }
  }
  return [...names].sort((a, b) => a.localeCompare(b));
}

function inferSerdeDefault(typeName) {
  const t = typeName.trim();
  if (t.startsWith('Option<')) return 'null';
  if (t.startsWith('Vec<')) return '[]';
  if (t === 'String') return '""';
  if (t === 'bool') return 'false';
  if (/^u\d+$/.test(t) || /^i\d+$/.test(t) || t === 'usize' || t === 'isize') return '0';
  return '(serde default)';
}

function parseConfigDefaults() {
  const configDir = path.join(ROOT, 'crates/microclaw/src/engine/config');
  const text = fs
    .readdirSync(configDir)
    .filter((f) => f.endsWith('.rs'))
    .sort()
    .map((f) => read(path.join('crates/microclaw/src/engine/config', f)))
    .join('\n');

  const fnDefaults = new Map();
  const fnRe = /fn\s+(default_[a-z0-9_]+)\s*\(\)\s*->[^\{]+\{\n\s*([^\n]+)\n\}/g;
  let m;
  while ((m = fnRe.exec(text)) !== null) {
    const name = m[1];
    const value = m[2].trim().replace(/;$/, '');
    fnDefaults.set(name, value);
  }

  const structMatch = text.match(/pub struct Config \{([\s\S]*?)\n\}/);
  if (!structMatch) {
    throw new Error('Failed to parse Config struct');
  }

  const lines = structMatch[1].split('\n');
  let pending = null;
  const rows = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    const attrDefault = line.match(/^#\[serde\(default\s*=\s*"([a-z0-9_]+)"\)\]$/i);
    if (attrDefault) {
      pending = { kind: 'fn', value: attrDefault[1] };
      continue;
    }
    if (line === '#[serde(default)]') {
      pending = { kind: 'serde' };
      continue;
    }
    // Runtime-only fields (`#[serde(skip)]`) cannot be set in a config file.
    if (/^#\[serde\(skip\)\]$/.test(line)) {
      pending = { kind: 'skip' };
      continue;
    }
    // Input-only 0.31 keys (`skip_serializing`, see `versioning::MOVED_KEYS`) are
    // not 1.0 config keys: they load only from a file without `version`.
    if (/^#\[serde\(.*\bskip_serializing\b/.test(line) || line === 'skip_serializing,') {
      pending = { kind: 'skip' };
      continue;
    }

    const field = line.match(/^pub\s+([a-z0-9_]+):\s*([^,]+),$/i);
    if (!field) continue;

    if (pending?.kind === 'skip') {
      pending = null;
      continue;
    }

    const key = field[1];
    const typeName = field[2].trim();
    let defaultValue = '(required/no serde default)';
    let source = 'none';

    if (pending?.kind === 'fn') {
      source = pending.value;
      defaultValue = fnDefaults.get(pending.value) ?? '(unknown function default)';
    } else if (pending?.kind === 'serde') {
      source = 'serde(default)';
      defaultValue = inferSerdeDefault(typeName);
    }

    rows.push({ key, typeName, source, defaultValue });
    pending = null;
  }

  return rows;
}

function parseProviderPresets() {
  const text = read('crates/microclaw/src/engine/setup/presets.rs');
  const arrMatch = text.match(/const\s+PROVIDER_PRESETS:\s*&\[ProviderPreset\]\s*=\s*&\[([\s\S]*?)\n\];/);
  if (!arrMatch) {
    throw new Error('Failed to parse PROVIDER_PRESETS');
  }
  const body = arrMatch[1];
  const blockRe = /ProviderPreset\s*\{([\s\S]*?)\n\s*\},/g;
  const rows = [];
  let m;
  while ((m = blockRe.exec(body)) !== null) {
    const block = m[1];
    const id = block.match(/id:\s*"([^"]+)"/)?.[1] ?? '';
    const label = block.match(/label:\s*"([^"]+)"/)?.[1] ?? '';
    const protocolRaw = block.match(/protocol:\s*ProviderProtocol::([A-Za-z]+)/)?.[1] ?? 'OpenAiCompat';
    const base = block.match(/default_base_url:\s*"([^"]*)"/)?.[1] ?? '';
    const modelsRaw = block.match(/models:\s*&\[([\s\S]*?)\]/)?.[1] ?? '';
    const firstModel = modelsRaw.match(/"([^"]+)"/)?.[1] ?? '';

    if (!id) continue;
    rows.push({
      id,
      label,
      protocol: protocolRaw === 'Anthropic' ? 'native_anthropic' : 'openai_compatible',
      defaultBaseUrl: base || '(provider default)',
      defaultModel: firstModel || '(none)',
    });
  }
  return rows;
}

function parseChannelDeclarations() {
  const text = read('src/channels/capabilities.rs');
  const order = text.match(/pub const ALL:\s*&\[&ChannelDeclaration\]\s*=\s*&\[([\s\S]*?)\];/);
  if (!order) {
    throw new Error('Failed to parse channel declaration order (ALL)');
  }
  const names = [...order[1].matchAll(/&([A-Z_]+)/g)].map((m) => m[1]);
  const blockRe = /pub const ([A-Z_]+): ChannelDeclaration = ChannelDeclaration \{([\s\S]*?)\n\};/g;
  const byConst = new Map();
  let m;
  while ((m = blockRe.exec(text)) !== null) {
    const block = m[2];
    const str = (key) => block.match(new RegExp(`\\b${key}:\\s*"([^"]*)"`))?.[1] ?? '';
    const bool = (key) => {
      const v = block.match(new RegExp(`\\b${key}:\\s*(true|false)`))?.[1];
      if (v === undefined) throw new Error(`channel ${m[1]}: missing capability ${key}`);
      return v === 'true';
    };
    const maxLen = block.match(/max_text_len:\s*(?:Some\(([\d_]+)\)|None)/);
    if (!maxLen) throw new Error(`channel ${m[1]}: missing max_text_len`);
    const notesBody = block.match(/notes:\s*&\[([\s\S]*?)\n\s*\],/)?.[1] ?? '';
    const notes = [...notesBody.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((n) => n[1].replace(/\\"/g, '"'));
    byConst.set(m[1], {
      name: str('name'),
      label: str('label'),
      tier: block.match(/tier:\s*SupportTier::([A-Za-z]+)/)?.[1]?.toLowerCase() ?? '',
      feature: block.match(/feature:\s*Some\("([^"]+)"\)/)?.[1] ?? null,
      edit_message: bool('edit_message'),
      buttons: bool('buttons'),
      send_file: bool('send_file'),
      threads: bool('threads'),
      reply_quote: bool('reply_quote'),
      typing_indicator: bool('typing_indicator'),
      pin: bool('pin'),
      idempotent_send: bool('idempotent_send'),
      max_text_len: maxLen[1] ? Number(maxLen[1].replace(/_/g, '')) : null,
      notes,
    });
  }
  const rows = names.map((n) => {
    const row = byConst.get(n);
    if (!row || !row.name) throw new Error(`channel declaration ${n} could not be parsed`);
    return row;
  });
  if (rows.length !== byConst.size) {
    throw new Error('every ChannelDeclaration must be listed in ALL');
  }
  return rows;
}

function renderChannelsMd(rows) {
  const yes = (v) => (v ? 'yes' : 'no');
  const lines = [];
  lines.push('# Generated Channel Capability Matrix');
  lines.push('');
  lines.push('This file is generated by `scripts/generate_docs_artifacts.mjs` from the declarations in `src/channels/capabilities.rs`. Do not edit manually.');
  lines.push('');
  lines.push('The inbound pipeline drives progress updates, approval prompts and file-diff messages from these declarations:');
  lines.push('');
  lines.push('- **Progress heartbeat** needs *edit message* (one message edited in place; opt in with `channels.<name>.progress_updates`).');
  lines.push('- **Approval buttons** need *buttons*; without them the approval prompt is plain text answered with `1`, `2` or `3`.');
  lines.push('- **File-diff messages** are plain messages and work on every channel (same opt-in as the heartbeat).');
  lines.push('');
  lines.push('| Channel | Tier | Edit message | Buttons | Send file | Threads | Reply quote | Typing | Pin | Idempotent send | Max text | Cargo feature |');
  lines.push('|---|---|---|---|---|---|---|---|---|---|---|---|');
  for (const r of rows) {
    lines.push(
      `| ${r.label} (\`${r.name}\`) | ${r.tier} | ${yes(r.edit_message)} | ${yes(r.buttons)} | ${yes(r.send_file)} | ${yes(r.threads)} | ${yes(r.reply_quote)} | ${yes(r.typing_indicator)} | ${yes(r.pin)} | ${yes(r.idempotent_send)} | ${r.max_text_len ?? 'no limit'} | ${r.feature ? `\`${r.feature}\`` : 'always built'} |`,
    );
  }
  lines.push('');
  lines.push('## Notes');
  lines.push('');
  for (const r of rows) {
    if (r.notes.length === 0) continue;
    lines.push(`### ${r.label}`);
    lines.push('');
    for (const note of r.notes) {
      lines.push(`- ${note}`);
    }
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

function renderToolsMd(names) {
  const lines = [];
  lines.push('# Generated Built-in Tools');
  lines.push('');
  lines.push('This file is generated by `scripts/generate_docs_artifacts.mjs`. Do not edit manually.');
  lines.push('');
  lines.push(`Total built-in tools: **${names.length}**`);
  lines.push('');
  for (const name of names) {
    lines.push(`- \`${name}\``);
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

function renderConfigMd(rows) {
  const lines = [];
  lines.push('# Generated Config Defaults');
  lines.push('');
  lines.push('This file is generated by `scripts/generate_docs_artifacts.mjs`. Do not edit manually.');
  lines.push('');
  lines.push('| Key | Type | Default Source | Default Value |');
  lines.push('|---|---|---|---|');
  for (const r of rows) {
    lines.push(`| \`${r.key}\` | \`${r.typeName}\` | \`${r.source}\` | \`${String(r.defaultValue).replace(/\|/g, '\\|')}\` |`);
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

function renderProvidersMd(rows) {
  const lines = [];
  lines.push('# Generated Provider Matrix');
  lines.push('');
  lines.push('This file is generated by `scripts/generate_docs_artifacts.mjs`. Do not edit manually.');
  lines.push('');
  lines.push('| Provider ID | Label | Protocol | Default Base URL | Default Model |');
  lines.push('|---|---|---|---|---|');
  for (const r of rows) {
    lines.push(`| \`${r.id}\` | ${r.label} | \`${r.protocol}\` | \`${r.defaultBaseUrl}\` | \`${r.defaultModel}\` |`);
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

function withWebsiteFrontmatter(id, title, body) {
  return `---\nid: ${id}\ntitle: ${title}\n---\n\n${body}`;
}

function main() {
  const checkOnly = process.argv.includes('--check');
  const skipSite = process.argv.includes('--no-site') || process.argv.includes('--no-website');

  const tools = parseBuiltinTools();
  const configDefaults = parseConfigDefaults();
  const providers = parseProviderPresets();
  const channels = parseChannelDeclarations();

  const rootOutputs = [
    {
      file: 'docs/generated/tools.md',
      content: renderToolsMd(tools),
    },
    {
      file: 'docs/generated/config-defaults.md',
      content: renderConfigMd(configDefaults),
    },
    {
      file: 'docs/generated/provider-matrix.md',
      content: renderProvidersMd(providers),
    },
    {
      file: 'docs/generated/channel-capabilities.md',
      content: renderChannelsMd(channels),
    },
  ];

  const siteOutputs = [
    {
      file: 'site/docs/generated-tools.md',
      content: withWebsiteFrontmatter(
        'generated-tools',
        'Generated Tools',
        renderToolsMd(tools),
      ),
    },
    {
      file: 'site/docs/generated-config-defaults.md',
      content: withWebsiteFrontmatter(
        'generated-config-defaults',
        'Generated Config Defaults',
        renderConfigMd(configDefaults),
      ),
    },
    {
      file: 'site/docs/generated-provider-matrix.md',
      content: withWebsiteFrontmatter(
        'generated-provider-matrix',
        'Generated Provider Matrix',
        renderProvidersMd(providers),
      ),
    },
    {
      file: 'site/docs/generated-channel-capabilities.md',
      content: withWebsiteFrontmatter(
        'generated-channel-capabilities',
        'Channel Capability Matrix',
        renderChannelsMd(channels),
      ),
    },
  ];

  const outputs = skipSite ? rootOutputs : [...rootOutputs, ...siteOutputs];

  let changed = 0;
  for (const out of outputs) {
    const didChange = writeIfChanged(out.file, out.content);
    if (didChange) {
      changed += 1;
      console.log(`updated ${out.file}`);
    }
  }

  if (checkOnly && changed > 0) {
    console.error(`generated docs are out of date (${changed} files changed)`);
    process.exit(1);
  }

  if (changed === 0) {
    console.log('generated docs are up to date');
  }
}

main();
