const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');
const Database = require('better-sqlite3');
const { Telegraf } = require('telegraf');

const scrypt = promisify(crypto.scrypt);
const token = process.env.BOT_TOKEN;
if (!token) throw new Error('BOT_TOKEN is required.');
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
  if (!user.pin_hash) { ctx.reply('أولاً أنشئ كلمة مرور باستخدام /setpin.'); return false; }
  if (!isUnlocked(user)) { ctx.reply('افتح خزنتك أولاً باستخدام /unlock.'); return false; }
  return true;
}
function safeName(name) {
  return path.basename(String(name || 'file').replace(/[\0-\x1f]/g, '')).slice(0, 180) || 'file';
}
async function hashPin(pin, salt = crypto.randomBytes(16)) {
  const hash = await scrypt(pin, salt, 64);
  return { salt: salt.toString('hex'), hash: hash.toString('hex') };
}
async function promptPin(ctx, user, mode) {
  pending.set(user.telegram_id, { mode, step: 'first' });
  await ctx.reply(mode === 'unlock'
    ? 'أرسل كلمة المرور برسالة خاصة الآن. سيتم حذف الرسالة بعد قراءتها.'
    : 'أرسل كلمة مرور فريدة (8 أحرف على الأقل) برسالة خاصة. سيتم حذف الرسالة بعد قراءتها.');
}

bot.use(async (ctx, next) => {
  if (!ctx.chat || ctx.chat.type !== 'private' || !ctx.from) return;
  ctx.state.user = getUser(ctx.from);
  await next();
});
bot.start(ctx => ctx.reply('مرحباً بك في خزنة الملفات. كل مستخدم يرى ملفاته فقط إلا إذا شاركها صراحةً.\n\nابدأ بـ /setpin ثم /unlock. استخدم /help للأوامر.'));
bot.help(ctx => ctx.reply(
  '/setpin — إنشاء أو تغيير كلمة المرور\n/unlock — فتح الخزنة لمدة 30 دقيقة\n/lock — قفل الخزنة\n' +
  '/folder اسم — إنشاء مجلد\n/folders — عرض مجلداتك؛ /use <معرّف> لاختيار مجلد\n/files [معرّف_المجلد] — عرض الملفات\n' +
  'أرسل مستنداً بعد اختيار مجلد لحفظه.\n/get <معرّف_الملف> — تنزيل ملف مسموح لك\n' +
  '/share <معرّف_الملف> <معرّف_تلغرام> — مشاركة ملف\n/unshare <معرّف_الملف> <معرّف_تلغرام> — إلغاء المشاركة\n' +
  '/forward <معرّف_الملف> <معرّف_تلغرام> — إرسال نسخة\nللمدير: /online و /userfiles <معرّف_تلغرام> (بيانات وصفية فقط).'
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
  db.prepare('INSERT INTO folders (id,owner_id,name,created_at) VALUES (?,?,?,?)').run(id, user.id, name, now());
  activeFolders.set(user.telegram_id, id);
  audit.run(user.id, 'folder.create', id, now());
  ctx.reply(`تم إنشاء المجلد <b>${escapeHtml(name)}</b> ومعرّفه <code>${id}</code> وتم اختياره للرفع.`, { parse_mode: 'HTML' });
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
    rows = db.prepare('SELECT id,filename,size_bytes FROM files WHERE owner_id=? AND folder_id=? ORDER BY created_at DESC LIMIT 50').all(user.id, folder.id);
  } else {
    rows = db.prepare(`SELECT f.id,f.filename,f.size_bytes,u.display_name AS owner FROM files f JOIN users u ON u.id=f.owner_id
      WHERE f.owner_id=? OR EXISTS (SELECT 1 FROM file_shares s WHERE s.file_id=f.id AND s.user_id=?) ORDER BY f.created_at DESC LIMIT 50`).all(user.id, user.id);
  }
  if (!rows.length) return ctx.reply('لا توجد ملفات هنا.');
  ctx.reply(rows.map(f => `📄 ${escapeHtml(f.filename)} — <code>${f.id}</code> — ${Math.ceil(f.size_bytes / 1024)} KB${f.owner ? ` — مشاركة من ${escapeHtml(f.owner)}` : ''}`).join('\n'), { parse_mode: 'HTML' });
});
function accessibleFile(user, fileId) {
  return db.prepare(`SELECT f.* FROM files f WHERE f.id=? AND
    (f.owner_id=? OR EXISTS (SELECT 1 FROM file_shares s WHERE s.file_id=f.id AND s.user_id=?))`).get(fileId, user.id, user.id);
}
function fileOnDisk(file) {
  if (file.disk_name.endsWith('.enc')) throw new Error('LEGACY_ENCRYPTED_FILE');
  return fs.readFileSync(path.join(storageDir, file.disk_name));
}
bot.command('get', async ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const file = accessibleFile(user, ctx.message.text.split(/\s+/)[1]);
  if (!file) return ctx.reply('الملف غير موجود أو لم تتم مشاركته معك.');
  try {
    await ctx.replyWithDocument({ source: fileOnDisk(file), filename: file.filename });
    audit.run(user.id, 'file.download', file.id, now());
  } catch (error) {
    console.error('Download failed:', error.message);
    ctx.reply(error.message === 'LEGACY_ENCRYPTED_FILE'
      ? 'هذا ملف مشفر من الإصدار القديم. أعد تشغيل الإصدار القديم مع MASTER_KEY القديم لتنزيله أولاً؛ لا تحذف المفتاح قبل حفظ نسخة منه.'
      : 'تعذر فتح الملف. تحقق من وجود ملف التخزين.');
  }
});
bot.command('share', ctx => {
  const user = ctx.state.user;
  if (!requireUnlocked(ctx, user)) return;
  const [, fileId, targetId] = ctx.message.text.trim().split(/\s+/);
  const file = db.prepare('SELECT id FROM files WHERE id=? AND owner_id=?').get(fileId, user.id);
  const target = db.prepare('SELECT id,telegram_id FROM users WHERE telegram_id=?').get(targetId);
  if (!file) return ctx.reply('يمكن مشاركة ملفاتك أنت فقط.');
  if (!target) return ctx.reply('المستخدم غير مسجل. اطلب منه بدء البوت أولاً.');
  if (target.id === user.id) return ctx.reply('الملف ملكك بالفعل.');
  db.prepare('INSERT OR IGNORE INTO file_shares (file_id,user_id,granted_by,created_at) VALUES (?,?,?,?)').run(file.id, target.id, user.id, now());
  audit.run(user.id, 'file.share', `${file.id}->${targetId}`, now());
  ctx.reply(`تمت مشاركة الملف. لإلغاء الصلاحية: /unshare ${fileId} ${targetId}`);
  bot.telegram.sendMessage(target.telegram_id, 'شارك معك مستخدم ملفاً. افتح البوت ثم نفّذ /unlock و /files.').catch(() => {});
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
    await bot.telegram.sendDocument(target.telegram_id, { source: fileOnDisk(file), filename: file.filename }, { caption: 'أُرسل إليك الملف بناءً على طلب مستخدم لديه صلاحية عليه.' });
    audit.run(user.id, 'file.forward', `${file.id}->${targetId}`, now());
    ctx.reply('تم إرسال الملف.');
  } catch (error) {
    console.error('Forward failed:', error.message);
    ctx.reply(error.message === 'LEGACY_ENCRYPTED_FILE' ? 'هذا ملف من الإصدار القديم. يلزم تنزيله باستخدام الإصدار القديم ومفتاحه أولاً.' : 'تعذر إرسال الملف.');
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
  const diskName = `${crypto.randomUUID()}.bin`;
  const diskPath = path.join(storageDir, diskName);
  try {
    const url = await ctx.telegram.getFileLink(doc.file_id);
    const response = await fetch(url.href);
    if (!response.ok) throw new Error(`Telegram download returned ${response.status}`);
    const data = Buffer.from(await response.arrayBuffer());
    if (data.length > maxFileBytes) return ctx.reply('الملف أكبر من الحد المسموح.');
    fs.writeFileSync(diskPath, data, { mode: 0o600, flag: 'wx' });
    const id = crypto.randomUUID().slice(0, 8);
    db.prepare('INSERT INTO files (id,owner_id,folder_id,filename,mime_type,size_bytes,disk_name,created_at) VALUES (?,?,?,?,?,?,?,?)')
      .run(id, user.id, folder.id, safeName(doc.file_name), doc.mime_type || null, data.length, diskName, now());
    audit.run(user.id, 'file.upload', id, now());
    ctx.reply(`تم حفظ الملف. معرّفه: <code>${id}</code>`, { parse_mode: 'HTML' });
  } catch (error) {
    try { fs.rmSync(diskPath, { force: true }); } catch {}
    console.error('Upload failed:', error.message);
    ctx.reply('تعذر حفظ الملف. تأكد من صلاحية Telegram والتخزين الدائم في Railway.');
  }
});
bot.command('online', ctx => {
  const user = ctx.state.user;
  if (!isAdmin(user)) return ctx.reply('هذا الأمر للمدير المصرّح له فقط.');
  if (!requireUnlocked(ctx, user)) return;
  const rows = db.prepare('SELECT telegram_id,display_name,username,last_seen FROM users WHERE last_seen>? ORDER BY last_seen DESC LIMIT 100').all(now() - 5 * 60 * 1000);
  ctx.reply(rows.length ? `نشطون خلال آخر 5 دقائق (${rows.length}):\n` + rows.map(r => `${escapeHtml(r.display_name)} — <code>${r.telegram_id}</code>${r.username ? ` (@${escapeHtml(r.username)})` : ''}`).join('\n') : 'لا يوجد مستخدمون نشطون خلال آخر 5 دقائق.', { parse_mode: 'HTML' });
});
bot.command('userfiles', ctx => {
  const user = ctx.state.user;
  if (!isAdmin(user)) return ctx.reply('هذا الأمر للمدير المصرّح له فقط.');
  if (!requireUnlocked(ctx, user)) return;
  const targetId = ctx.message.text.trim().split(/\s+/)[1];
  const target = db.prepare('SELECT id,display_name FROM users WHERE telegram_id=?').get(targetId);
  if (!target) return ctx.reply('المستخدم غير موجود.');
  const rows = db.prepare(`SELECT f.id,f.filename,f.size_bytes,fo.name AS folder FROM files f JOIN folders fo ON fo.id=f.folder_id
    WHERE f.owner_id=? ORDER BY f.created_at DESC LIMIT 100`).all(target.id);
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
  try { await ctx.deleteMessage(message.message_id); } catch {}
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
    return ctx.reply(lockedUntil ? 'تم قفل الدخول 15 دقيقة بعد 5 محاولات خاطئة.' : `كلمة مرور خاطئة. تبقى ${5 - failed} محاولات قبل القفل المؤقت.`);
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
bot.launch().then(() => console.log('Shared vault bot is running.')).catch(error => {
  console.error('Bot startup failed:', error);
  process.exit(1);
});
process.once('SIGINT', () => bot.stop('SIGINT'));
process.once('SIGTERM', () => bot.stop('SIGTERM'));
