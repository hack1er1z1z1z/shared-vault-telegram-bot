const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');
const Database = require('better-sqlite3');
const { Telegraf } = require('telegraf');

const scrypt = promisify(crypto.scrypt);
const token = process.env.BOT_TOKEN;
const keyHex = process.env.MASTER_KEY;
if (!token) throw new Error('BOT_TOKEN is required.');
if (!keyHex || !/^[a-fA-F0-9]{64}$/.test(keyHex)) {
  throw new Error('MASTER_KEY must be 64 hexadecimal characters (32 random bytes).');
}
const masterKey = Buffer.from(keyHex, 'hex');
const dbPath = path.resolve(process.env.DATABASE_PATH || './data/vault.sqlite3');
const storageDir = path.resolve(process.env.STORAGE_DIR || './data/files');
const maxFileBytes = Number(process.env.MAX_FILE_MB || 18) * 1024 * 1024;
const adminIds = new Set((process.env.ADMIN_TELEGRAM_IDS || '').split(',').map(x => x.trim()).filter(Boolean));
const pinLockMs = 15 * 60 * 1000;
const sessionMs = 30 * 60 * 1000;

fs.mkdirSync(path.dirname(dbPath), { recursive: true });
fs.mkdirSync(storageDir, { recursive: true });
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    telegram_id TEXT NOT NULL UNIQUE,
    username TEXT,
    display_name TEXT NOT NULL,
    pin_salt TEXT,
    pin_hash TEXT,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    mime_type TEXT,
    size_bytes INTEGER NOT NULL,
    disk_name TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS file_shares (
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    granted_by INTEGER NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (file_id, user_id)
  );
  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    actor_id INTEGER,
    action TEXT NOT NULL,
    target TEXT,
    created_at INTEGER NOT NULL
  );
`);

const bot = new Telegraf(token);
const pending = new Map();
const sessions = new Map();
const activeFolders = new Map();
const now = () => Date.now();
const displayName = from => [from.first_name, from.last_name].filter(Boolean).join(' ').slice(0, 100) || 'Telegram user';
const escapeHtml = value => String(value).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const audit = db.prepare('INSERT INTO audit_log (actor_id, action, target, created_at) VALUES (?, ?, ?, ?)');

function privateChat(ctx) {
  return ctx.chat && ctx.chat.type === 'private';
}
function getUser(from) {
  const tid = String(from.id);
  db.prepare(`INSERT INTO users (telegram_id, username, display_name, created_at, last_seen)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(telegram_id) DO UPDATE SET username=excluded.username, display_name=excluded.display_name, last_seen=excluded.last_seen`)
    .run(tid, from.username || null, displayName(from), now(), now());
  return db.prepare('SELECT * FROM users WHERE telegram_id=?').get(tid);
}
function isAdmin(user) { return adminIds.has(user.telegram_id); }
function isUnlocked(user) { return (sessions.get(user.telegram_id) || 0) > now(); }
function requireUnlocked(ctx, user) {
  if (!user.pin_hash) {
    ctx.reply('أولاً أنشئ كلمة مرور باستخدام /setpin.');
    return false;
  }
  if (!isUnlocked(user)) {
    ctx.reply('افتح خزنتك أولاً باستخدام /unlock.');
    return false;
  }
  return true;
}
function safeName(name) {
  return path.basename(String(name || 'file').replace(/[\0-\x1f]/g, '')).slice(0, 180) || 'file';
}
function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', masterKey, iv);
  const body = Buffer.concat([cipher.update(plain), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]);
}
function decrypt(blob) {
  if (blob.length < 28) throw new Error('Invalid encrypted file.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', masterKey, blob.subarray(0, 12));
  decipher.setAuthTag(blob.subarray(12, 28));
  return Buffer.concat([decipher.update(blob.subarray(28)), decipher.final()]);
}
async function hashPin(pin, salt = crypto.randomBytes(16)) {
  const hash = await scrypt(pin, salt, 64);
  return { salt: salt.toString('hex'), hash: hash.toString('hex') };
}
async function promptPin(ctx, user, mode) {
  pending.set(user.telegram_id, { mode, step: 'first' });
  await ctx.reply(mode === 'unlock'
    ? 'أرسل كلمة المرور برسالة خاصة الآن. سيتم حذف الرسالة بعد قراءتها.'
    : 'أرسل كلمة مرور طويلة وفريدة (8 أحرف على الأقل) برسالة خاصة. سيتم حذفها بعد قراءتها.');
}

bot.use(async (ctx, next) => {
  if (!privateChat(ctx) || !ctx.from) return;
  const user = getUser(ctx.from);
  ctx.state.user = user;
  await next();
});

bot.start(ctx => ctx.reply(
  'مرحباً بك في خزنة الملفات الخاصة. كل مستخدم يرى ملفاته فقط إلا إذا شارك ملفاً صراحةً.\n\n' +
  'ابدأ بـ /setpin لإنشاء كلمة مرور، ثم /unlock لفتح الخزنة.\n' +
  'استخدم /help لعرض الأوامر. لا ترسل معلوماتك السرية في مجموعات.'
));
bot.help(ctx => ctx.reply(
  '/setpin — إنشاء أو تغيير كلمة المرور (8 أحرف كحد أدنى)\n' +
  '/unlock — فتح الخزنة لمدة 30 دقيقة\n' +
  '/lock — قفل الخزنة الآن\n' +
  '/folder اسم — إنشاء مجلد\n' +
  '/folders — عرض مجلداتك؛ ثم /use <معرّف> لاختيار مجلد الرفع\n' +
  '/files [معرّف_المجلد] — عرض الملفات التي تملكها أو شاركت معك\n' +
  'أرسل مستنداً بعد اختيار مجلد لحفظه مشفراً.\n' +
  '/get <معرّف_الملف> — تنزيل ملف مسموح لك به\n' +
  '/share <معرّف_الملف> <معرّف_تلغرام> — مشاركة ملف مع مستخدم مسجل\n' +
  '/forward <معرّف_الملف> <معرّف_تلغرام> — إرسال نسخة إلى مستخدم مسجل\n\n' +
  'المدير المصرّح له عبر إعداد Railway يمكنه /online و /userfiles <معرّف_تلغرام> لرؤية حالة الاتصال وبيانات وصفية فقط؛ لا يمكنه فتح الملفات الخاصة.'
));

bot.command('setpin', async ctx => {
  const user = ctx.state.user;
  if (user.pin_hash && !isUnlocked(user)) return ctx.reply('افتح الخزنة أولاً باستخدام /unlock قبل تغيير كلمة المرور.');
  await promptPin(ctx, user, 'setpin');
});
bot.command('unlock', async ctx => {
  const user = ctx.state.user;
  if (!user.pin_hash) return ctx.reply('لا توجد كلمة مرور بعد. استخدم /setpin لإنشائها.');
  await promptPin(ctx, user, 'unlock');
});
bot.command('lock', ctx => {
  sessions.delete(ctx.state.user.telegram_id);
  pending.delete(ctx.state.user.telegram_id);
  ctx.reply('تم قفل الخزنة.');
});

bot.command('folder', ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const name = ctx.message.text.replace(/^\/folder(?:@\w+)?\s*/i, '').trim();
  if (!name || name.length > 80) return ctx.reply('استخدم: /folder اسم (حتى 80 حرفاً).');
  const id = crypto.randomUUID().slice(0, 8);
  db.prepare('INSERT INTO folders (id, owner_id, name, created_at) VALUES (?, ?, ?, ?)').run(id, user.id, name, now());
  activeFolders.set(user.telegram_id, id);
  audit.run(user.id, 'folder.create', id, now());
  ctx.reply(`تم إنشاء المجلد <b>${escapeHtml(name)}</b> ومعرّفه <code>${id}</code>، وتم اختياره للرفع.`, { parse_mode: 'HTML' });
});
bot.command('folders', ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const rows = db.prepare('SELECT id,name FROM folders WHERE owner_id=? ORDER BY created_at DESC').all(user.id);
  if (!rows.length) return ctx.reply('لا توجد مجلدات. أنشئ واحداً عبر /folder اسم.');
  ctx.reply(rows.map(r => `📁 ${escapeHtml(r.name)} — <code>${r.id}</code>`).join('\n'), { parse_mode: 'HTML' });
});
bot.command('use', ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const id = ctx.message.text.split(/\s+/)[1];
  const folder = db.prepare('SELECT id,name FROM folders WHERE id=? AND owner_id=?').get(id, user.id);
  if (!folder) return ctx.reply('المجلد غير موجود أو لا تملكه.');
  activeFolders.set(user.telegram_id, folder.id);
  ctx.reply(`المجلد المحدد للرفع: ${escapeHtml(folder.name)} (${folder.id})`, { parse_mode: 'HTML' });
});

bot.command('files', ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const folderId = ctx.message.text.split(/\s+/)[1];
  let rows;
  if (folderId) {
    const folder = db.prepare('SELECT id FROM folders WHERE id=? AND owner_id=?').get(folderId, user.id);
    if (!folder) return ctx.reply('المجلد غير موجود أو لا تملكه.');
    rows = db.prepare('SELECT id,filename,size_bytes,created_at FROM files WHERE owner_id=? AND folder_id=? ORDER BY created_at DESC LIMIT 50').all(user.id, folder.id);
  } else {
    rows = db.prepare(`SELECT f.id,f.filename,f.size_bytes,f.created_at,u.display_name AS owner FROM files f
      JOIN users u ON u.id=f.owner_id
      WHERE f.owner_id=? OR EXISTS (SELECT 1 FROM file_shares s WHERE s.file_id=f.id AND s.user_id=?)
      ORDER BY f.created_at DESC LIMIT 50`).all(user.id, user.id);
  }
  if (!rows.length) return ctx.reply('لا توجد ملفات هنا.');
  ctx.reply(rows.map(f => `📄 ${escapeHtml(f.filename)} — <code>${f.id}</code> — ${Math.ceil(f.size_bytes / 1024)} KB${f.owner ? ` — مشاركة من ${escapeHtml(f.owner)}` : ''}`).join('\n'), { parse_mode: 'HTML' });
});

function accessibleFile(user, fileId) {
  return db.prepare(`SELECT f.* FROM files f WHERE f.id=? AND
    (f.owner_id=? OR EXISTS (SELECT 1 FROM file_shares s WHERE s.file_id=f.id AND s.user_id=?))`).get(fileId, user.id, user.id);
}
bot.command('get', async ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const fileId = ctx.message.text.split(/\s+/)[1];
  const file = accessibleFile(user, fileId);
  if (!file) return ctx.reply('الملف غير موجود أو لم تتم مشاركته معك.');
  try {
    const data = decrypt(fs.readFileSync(path.join(storageDir, file.disk_name)));
    await ctx.replyWithDocument({ source: data, filename: file.filename }, { caption: 'تم فك التشفير مؤقتاً لإرسال الملف إليك.' });
    audit.run(user.id, 'file.download', file.id, now());
  } catch (error) {
    console.error('File decrypt/send failed:', error.message);
    ctx.reply('تعذر فتح الملف. تحقق من مفتاح التشفير والتخزين الدائم في Railway.');
  }
});
bot.command('share', ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const [, fileId, targetId] = ctx.message.text.trim().split(/\s+/);
  const file = db.prepare('SELECT id FROM files WHERE id=? AND owner_id=?').get(fileId, user.id);
  const target = db.prepare('SELECT id,telegram_id FROM users WHERE telegram_id=?').get(targetId);
  if (!file) return ctx.reply('يمكن مشاركة ملفاتك أنت فقط.');
  if (!target) return ctx.reply('المستخدم غير مسجل في البوت بعد. اطلب منه بدء البوت أولاً.');
  if (target.id === user.id) return ctx.reply('الملف ملكك بالفعل.');
  db.prepare('INSERT OR IGNORE INTO file_shares (file_id,user_id,granted_by,created_at) VALUES (?,?,?,?)').run(file.id, target.id, user.id, now());
  audit.run(user.id, 'file.share', `${file.id}->${targetId}`, now());
  ctx.reply(`تم منح ${targetId} صلاحية تنزيل هذا الملف. يمكنك إلغاء المشاركة عبر /unshare ${fileId} ${targetId}.`);
  bot.telegram.sendMessage(target.telegram_id, `شارك معك مستخدم ملفاً. افتح البوت، نفّذ /unlock ثم /files لعرضه.`).catch(() => {});
});
bot.command('unshare', ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const [, fileId, targetId] = ctx.message.text.trim().split(/\s+/);
  const file = db.prepare('SELECT id FROM files WHERE id=? AND owner_id=?').get(fileId, user.id);
  const target = db.prepare('SELECT id FROM users WHERE telegram_id=?').get(targetId);
  if (!file || !target) return ctx.reply('الملف أو المستخدم غير موجود، أو الملف ليس ملكك.');
  db.prepare('DELETE FROM file_shares WHERE file_id=? AND user_id=?').run(file.id, target.id);
  audit.run(user.id, 'file.unshare', `${file.id}->${targetId}`, now());
  ctx.reply('تم إلغاء المشاركة.');
});
bot.command('forward', async ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const [, fileId, targetId] = ctx.message.text.trim().split(/\s+/);
  const file = accessibleFile(user, fileId);
  const target = db.prepare('SELECT telegram_id FROM users WHERE telegram_id=?').get(targetId);
  if (!file) return ctx.reply('الملف غير موجود أو ليس لديك صلاحية عليه.');
  if (!target) return ctx.reply('المستلم غير مسجل. اطلب منه بدء البوت أولاً.');
  try {
    const data = decrypt(fs.readFileSync(path.join(storageDir, file.disk_name)));
    await bot.telegram.sendDocument(target.telegram_id, { source: data, filename: file.filename }, { caption: 'أُرسل إليك ملف بناءً على طلب صاحبه/مشاركه.' });
    audit.run(user.id, 'file.forward', `${file.id}->${targetId}`, now());
    ctx.reply('تم إرسال الملف.');
  } catch (error) {
    console.error('Forward failed:', error.message);
    ctx.reply('تعذر إرسال الملف.');
  }
});

bot.on('document', async ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const doc = ctx.message.document;
  const folderId = activeFolders.get(user.telegram_id);
  const folder = folderId && db.prepare('SELECT id FROM folders WHERE id=? AND owner_id=?').get(folderId, user.id);
  if (!folder) return ctx.reply('أنشئ مجلداً أو اختره أولاً عبر /folder اسم أو /use <معرّف>.');
  if (doc.file_size > maxFileBytes) return ctx.reply(`الحد الأقصى للملف ${Math.floor(maxFileBytes / 1024 / 1024)} MB.`);
  try {
    const url = await ctx.telegram.getFileLink(doc.file_id);
    const response = await fetch(url.href);
    if (!response.ok) throw new Error(`Telegram download returned ${response.status}`);
    const plain = Buffer.from(await response.arrayBuffer());
    if (plain.length > maxFileBytes) return ctx.reply('الملف أكبر من الحد المسموح.');
    const id = crypto.randomUUID().slice(0, 8);
    const diskName = `${crypto.randomUUID()}.enc`;
    fs.writeFileSync(path.join(storageDir, diskName), encrypt(plain), { mode: 0o600, flag: 'wx' });
    db.prepare('INSERT INTO files (id,owner_id,folder_id,filename,mime_type,size_bytes,disk_name,created_at) VALUES (?,?,?,?,?,?,?,?)')
      .run(id, user.id, folder.id, safeName(doc.file_name), doc.mime_type || null, plain.length, diskName, now());
    audit.run(user.id, 'file.upload', id, now());
    ctx.reply(`حُفظ الملف مشفراً. معرّفه: <code>${id}</code>`, { parse_mode: 'HTML' });
  } catch (error) {
    console.error('Upload failed:', error.message);
    ctx.reply('تعذر حفظ الملف. تأكد من صلاحية Telegram والتخزين الدائم في Railway.');
  }
});

bot.command('online', ctx => {
  const user = ctx.state.user;
  if (!isAdmin(user)) return ctx.reply('هذا الأمر متاح للمدير المصرّح له فقط.');
  if (!requireUnlocked(ctx, user)) return;
  const rows = db.prepare('SELECT telegram_id,display_name,username,last_seen FROM users WHERE last_seen>? ORDER BY last_seen DESC LIMIT 100').all(now() - 5 * 60 * 1000);
  ctx.reply(rows.length ? `نشطون خلال آخر 5 دقائق (${rows.length}):\n` + rows.map(r => `${escapeHtml(r.display_name)} — <code>${r.telegram_id}</code>${r.username ? ` (@${escapeHtml(r.username)})` : ''}`).join('\n') : 'لا يوجد مستخدمون نشطون خلال آخر 5 دقائق.', { parse_mode: 'HTML' });
});
bot.command('userfiles', ctx => {
  const user = ctx.state.user;
  if (!isAdmin(user)) return ctx.reply('هذا الأمر متاح للمدير المصرّح له فقط.');
  if (!requireUnlocked(ctx, user)) return;
  const targetId = ctx.message.text.trim().split(/\s+/)[1];
  const target = db.prepare('SELECT id,display_name FROM users WHERE telegram_id=?').get(targetId);
  if (!target) return ctx.reply('المستخدم غير موجود.');
  const rows = db.prepare(`SELECT f.id,f.filename,f.size_bytes,f.created_at,fo.name AS folder FROM files f
    JOIN folders fo ON fo.id=f.folder_id WHERE f.owner_id=? ORDER BY f.created_at DESC LIMIT 100`).all(target.id);
  audit.run(user.id, 'admin.metadata_view', targetId, now());
  ctx.reply(`بيانات وصفية فقط لملفات ${escapeHtml(target.display_name)} — لا يمكن للمدير فتح محتواها:\n` +
    (rows.length ? rows.map(f => `📄 ${escapeHtml(f.filename)} — ${escapeHtml(f.folder)} — <code>${f.id}</code> — ${Math.ceil(f.size_bytes / 1024)} KB`).join('\n') : 'لا توجد ملفات.'), { parse_mode: 'HTML' });
});

bot.on('text', async ctx => {
  const user = ctx.state.user;
  const state = pending.get(user.telegram_id);
  if (!state) return;
  const message = ctx.message;
  const value = message.text;
  try { await ctx.deleteMessage(message.message_id); } catch { /* Telegram may not permit deletion in every context. */ }
  if (state.mode === 'unlock') {
    if (user.locked_until > now()) {
      pending.delete(user.telegram_id);
      return ctx.reply(`الخزنة مقفلة مؤقتاً. حاول بعد ${Math.ceil((user.locked_until - now()) / 60000)} دقيقة.`);
    }
    const candidate = await hashPin(value, Buffer.from(user.pin_salt, 'hex'));
    if (crypto.timingSafeEqual(Buffer.from(candidate.hash, 'hex'), Buffer.from(user.pin_hash, 'hex'))) {
      db.prepare('UPDATE users SET failed_attempts=0,locked_until=0 WHERE id=?').run(user.id);
      sessions.set(user.telegram_id, now() + sessionMs);
      pending.delete(user.telegram_id);
      audit.run(user.id, 'account.unlock', null, now());
      return ctx.reply('تم فتح الخزنة لمدة 30 دقيقة.');
    }
    const failed = user.failed_attempts + 1;
    const lockedUntil = failed >= 5 ? now() + pinLockMs : 0;
    db.prepare('UPDATE users SET failed_attempts=?,locked_until=? WHERE id=?').run(lockedUntil ? 0 : failed, lockedUntil, user.id);
    pending.delete(user.telegram_id);
    audit.run(user.id, 'account.failed_unlock', null, now());
    return ctx.reply(lockedUntil ? 'تم قفل تسجيل الدخول 15 دقيقة بعد 5 محاولات خاطئة.' : `كلمة مرور خاطئة. تبقى ${5 - failed} محاولات قبل القفل المؤقت.`);
  }
  if (value.length < 8 || value.length > 128) {
    pending.delete(user.telegram_id);
    return ctx.reply('كلمة المرور يجب أن تكون بين 8 و128 حرفاً. أعد المحاولة عبر /setpin.');
  }
  if (state.step === 'first') {
    pending.set(user.telegram_id, { mode: 'setpin', step: 'confirm', pin: value });
    return ctx.reply('أرسل كلمة المرور نفسها مرة ثانية للتأكيد.');
  }
  if (state.pin !== value) {
    pending.delete(user.telegram_id);
    return ctx.reply('الكلمتان غير متطابقتين. ابدأ من جديد عبر /setpin.');
  }
  const result = await hashPin(value);
  db.prepare('UPDATE users SET pin_salt=?,pin_hash=?,failed_attempts=0,locked_until=0 WHERE id=?').run(result.salt, result.hash, user.id);
  sessions.set(user.telegram_id, now() + sessionMs);
  pending.delete(user.telegram_id);
  audit.run(user.id, 'account.set_pin', null, now());
  ctx.reply('تم تعيين كلمة المرور وفتح الخزنة لمدة 30 دقيقة.');
});

bot.catch((error, ctx) => {
  console.error(`Bot error on update ${ctx.update.update_id}:`, error);
  ctx.reply('حدث خطأ غير متوقع. حاول لاحقاً.').catch(() => {});
});

bot.launch().then(() => console.log('Encrypted vault bot is running.')).catch(error => {
  console.error('Bot startup failed:', error);
  process.exit(1);
});
process.once('SIGINT', () => bot.stop('SIGINT'));
process.once('SIGTERM', () => bot.stop('SIGTERM'));
