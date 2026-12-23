/**
 * PERSONAL STORAGE API — Cloudflare Worker
 * Separate from hens-assist-api.
 * Required D1 binding: DB -> personal-vault-db
 * Variables: ALLOWED_ORIGIN, TELEGRAM_CHAT_ID, TELEGRAM_TOPIC_ID
 * Secrets: VAULT_PASSWORD, SESSION_SECRET, TELEGRAM_BOT_TOKEN
 */
const VERSION = "1.19.0";
const MAX_FILE = 20 * 1024 * 1024;
const SESSION_TTL = 30 * 24 * 60 * 60;
const STORAGE_TOPICS=Object.freeze({"PROJECT STORAGE":93,"PERSONAL STORAGE":2615,"IPAD STORAGE":2616,"IPHONE STORAGE":2617});
function storageRoot(path){const first=String(path||"").split("/")[0];return Object.prototype.hasOwnProperty.call(STORAGE_TOPICS,first)?first:"PROJECT STORAGE";}
function topicForFolder(path){return STORAGE_TOPICS[storageRoot(path)];}
function rootForTopic(id){const found=Object.entries(STORAGE_TOPICS).find(([,topic])=>Number(topic)===Number(id));return found?found[0]:"PROJECT STORAGE";}

const reply = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers }
});
const allowedOrigin = env => env.ALLOWED_ORIGIN || "https://hendriseptian.github.io";
function cors(origin, env) {
  if (origin !== allowedOrigin(env)) return {};
  return { "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization", "Vary": "Origin" };
}

// Persistent KV response cache. Cache metadata only; never cache file bytes.
// Cache entries expire after 30 days as a storage-safety bound. The revision key
// itself is persistent and changes after every successful mutation.
const PERSISTENT_CACHE_TTL=30*24*60*60;
function isPersistentCacheRoute(url){
  const p=url.pathname;
  return p==="/api/folders"||p==="/api/stats"||p==="/api/files"||p==="/api/archive"||
    p==="/api/reports"||p==="/api/share-links"||p==="/api/telegram-import/inbox";
}
function isCacheMutation(req,url){
  if(req.method==="GET"||req.method==="OPTIONS")return false;
  return url.pathname.startsWith("/api/")&&url.pathname!=="/api/login"&&url.pathname!=="/api/upload";
}

function b64(bytes) {
  let s = ""; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
}
async function sign(payload, secret) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  return b64(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
}
async function hashShareToken(token) {
  const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(token));
  return [...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,"0")).join("");
}
async function shareEncryptionKey(secret) {
  const material=await crypto.subtle.digest("SHA-256",new TextEncoder().encode("personal-storage-share-url-v1:"+secret));
  return crypto.subtle.importKey("raw",material,{name:"AES-GCM"},false,["encrypt","decrypt"]);
}
function unb64(value) {
  const normalized=String(value||"").replace(/-/g,"+").replace(/_/g,"/");
  const padded=normalized+"=".repeat((4-normalized.length%4)%4);
  const raw=atob(padded);return Uint8Array.from(raw,c=>c.charCodeAt(0));
}
async function encryptShareToken(token,secret) {
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const key=await shareEncryptionKey(secret);
  const cipher=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(token));
  return b64(iv)+"."+b64(cipher);
}
async function decryptShareToken(value,secret) {
  const parts=String(value||"").split(".");
  if(parts.length!==2)throw new Error("Stored share URL is unavailable.");
  const key=await shareEncryptionKey(secret);
  const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(parts[0])},key,unb64(parts[1]));
  return new TextDecoder().decode(plain);
}
async function issueToken(env) {
  const payload = b64(new TextEncoder().encode(JSON.stringify({sub:"owner",exp:Math.floor(Date.now()/1000)+SESSION_TTL})));
  return payload + "." + await sign(payload, env.SESSION_SECRET);
}
async function authenticated(req, env) {
  const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i,"");
  const [payload, signature, extra] = token.split(".");
  if (!payload || !signature || extra || !env.SESSION_SECRET) return false;
  if (signature !== await sign(payload, env.SESSION_SECRET)) return false;
  try { const p = JSON.parse(atob(payload.replace(/-/g,"+").replace(/_/g,"/")));
    return p.sub === "owner" && p.exp > Math.floor(Date.now()/1000); } catch { return false; }
}
function cleanPath(value) {
  const parts = String(value || "").replace(/\\/g,"/").split("/").filter(Boolean).map(x=>x.trim());
  if (parts.length > 20 || parts.some(x=>x==="." || x===".." || x.length>180)) throw new Error("Folder name is too long (maximum 180 characters) or the folder path is invalid.");
  return parts.join("/");
}
function cleanName(value) { return String(value || "file").replace(/[\\/\0]/g,"_").replace(/\.\./g,"_").slice(0,240); }
async function ensureFolder(db, path) {
  if (!path) return null;
  // Fast path: most uploads target a folder that already exists. Avoid an
  // INSERT + SELECT for every path segment on every file.
  const existing = await db.prepare("SELECT id,archived_at FROM project_folders WHERE folder_path=?").bind(path).first();
  if (existing) {
    if(existing.archived_at) throw new Error("This folder is archived. Restore it before using it again.");
    return existing.id;
  }
  const parts = path.split("/");
  const name = parts.pop();
  const parentPath = parts.join("/");
  const parent = parentPath ? await ensureFolder(db, parentPath) : null;
  await db.prepare("INSERT OR IGNORE INTO project_folders(parent_id,folder_name,folder_path) VALUES(?,?,?)")
    .bind(parent,name,path).run();
  const row = await db.prepare("SELECT id FROM project_folders WHERE folder_path=?").bind(path).first();
  if (!row) throw new Error("Could not create or find folder: " + path);
  return row.id;
}

async function telegramImportWebhook(req, env) {
  const expected = String(env.TELEGRAM_IMPORT_WEBHOOK_SECRET || "");
  const supplied = String(req.headers.get("X-Telegram-Bot-Api-Secret-Token") || "");
  if (!expected || supplied !== expected) return reply({error:"Webhook unauthorized"},401);
  if (!env.TELEGRAM_IMPORT_CHAT_ID) return reply({error:"TELEGRAM_IMPORT_CHAT_ID is not configured"},503);

  const update = await req.json().catch(() => null);
  if (!update || !Number.isInteger(Number(update.update_id))) return reply({ok:true,ignored:true});
  const message = update.message || update.channel_post;
  if (!message) return reply({ok:true,ignored:true});

  // Telegram sends manually shared media in different Bot API fields:
  // document (send as file), video/photo (media albums), animation, audio and voice.
  // Pick the largest photo size so Telegram can later retrieve the best available image.
  const photoSizes = Array.isArray(message.photo) ? message.photo : [];
  const photo = photoSizes.length
    ? photoSizes.reduce((best,item) => Number(item?.file_size||0) >= Number(best?.file_size||0) ? item : best)
    : null;
  const media = message.document || message.video || message.animation ||
    message.audio || message.voice || message.video_note || photo;
  if (!media?.file_id) return reply({ok:true,ignored:true,reason:"no_supported_media"});
  
  const chatId = String(message.chat?.id || "");
  if (chatId !== String(env.TELEGRAM_IMPORT_CHAT_ID)) {
    console.warn("Telegram import update ignored: unexpected chat", {chat_id:chatId});
    return reply({ok:true,ignored:true});
  }

  const messageId = Number(message.message_id || 0);
  if (!messageId) return reply({ok:true,ignored:true});
  const topicId = Number(message.message_thread_id || 0) || null;
  const mimeType = String(media.mime_type ||
    (message.video ? "video/mp4" :
     message.animation ? "video/mp4" :
     message.audio ? "audio/mpeg" :
     message.voice ? "audio/ogg" :
     message.video_note ? "video/mp4" :
     photo ? "image/jpeg" : "application/octet-stream"));
  const extensionByMime = {
    "video/quicktime":"mov","video/mp4":"mp4","video/webm":"webm",
    "image/jpeg":"jpg","image/png":"png","image/webp":"webp",
    "audio/mpeg":"mp3","audio/ogg":"ogg","audio/mp4":"m4a"
  };
  const fallbackExtension = extensionByMime[mimeType.split(";")[0].toLowerCase()] || "bin";
  const originalName = cleanName(media.file_name ||
    (message.document ? ("telegram-document-" + messageId) :
     message.video ? ("telegram-video-" + messageId + "." + fallbackExtension) :
     message.animation ? ("telegram-animation-" + messageId + "." + fallbackExtension) :
     message.audio ? ("telegram-audio-" + messageId + "." + fallbackExtension) :
     message.voice ? ("telegram-voice-" + messageId + "." + fallbackExtension) :
     message.video_note ? ("telegram-video-note-" + messageId + "." + fallbackExtension) :
     ("telegram-photo-" + messageId + "." + fallbackExtension)));
  if (/\.bak$/i.test(originalName)) return reply({ok:true,ignored:true,reason:"excluded_extension",filename:originalName});

  try {
    await env.DB.prepare(`INSERT OR IGNORE INTO project_telegram_inbox
      (update_id,telegram_chat_id,message_thread_id,telegram_message_id,telegram_file_id,telegram_file_unique_id,original_filename,mime_type,file_size,caption,telegram_date,status)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending')`)
      .bind(
        Number(update.update_id), chatId, topicId, messageId,
        String(media.file_id), media.file_unique_id || null,
        originalName, mimeType,
        Number(media.file_size || 0), String(message.caption || "").slice(0,1000),
        Number(message.date || 0)
      ).run();
    // A Telegram webhook is an external mutation: advance the persistent cache
    // revision so other devices do not keep serving an old inbox snapshot.
    if(env.CACHE) {
      try { await env.CACHE.put("ps:v2:revision",crypto.randomUUID()); }
      catch(cacheError) { console.warn("PERSONAL_STORAGE_KV_WEBHOOK_INVALIDATION_FAILED",String(cacheError?.message||cacheError)); }
    }
    return reply({ok:true,received:true,media_type:message.document?"document":message.video?"video":message.animation?"animation":message.audio?"audio":message.voice?"voice":message.video_note?"video_note":"photo"});
  } catch (e) {
    console.error("TELEGRAM_IMPORT_WEBHOOK_FAILED", {
      message:String(e?.message || e).slice(0,1000),
      update_id:update.update_id,
      message_id:messageId
    });
    return reply({error:"Could not save Telegram media update"},500);
  }
}

const TELEGRAM_UPLOAD_INTERVAL_MS = 3200;
async function reserveTelegramUploadSlot(db) {
  const now = Date.now();
  // One atomic D1 row coordinates every tab/device and all four Telegram topics.
  const slot = await db.prepare(`UPDATE project_telegram_upload_limiter
    SET next_allowed_at = MAX(next_allowed_at, blocked_until, ?) + ?
    WHERE id=1
    RETURNING next_allowed_at - ? AS slot_at`)
    .bind(now, TELEGRAM_UPLOAD_INTERVAL_MS, TELEGRAM_UPLOAD_INTERVAL_MS).first();
  if (!slot || !Number.isFinite(Number(slot.slot_at))) {
    throw new Error("Telegram upload queue is not ready. Run migration 004_telegram_upload_limiter.sql first.");
  }
  const waitMs = Math.max(0, Number(slot.slot_at) - Date.now());
  if (waitMs > 0) await new Promise(resolve => setTimeout(resolve, waitMs));
}
async function applyTelegramCooldown(db, retryAfter) {
  const seconds = Math.max(1, Math.min(Number(retryAfter) || 1, 3600));
  const until = Date.now() + seconds * 1000;
  await db.prepare(`UPDATE project_telegram_upload_limiter
    SET blocked_until=MAX(blocked_until, ?), next_allowed_at=MAX(next_allowed_at, ?)
    WHERE id=1`).bind(until, until).run();
}
async function telegramUpload(env, file, folder, topicId) {
  const form = new FormData();
  form.append("chat_id", env.TELEGRAM_CHAT_ID);
  form.append("message_thread_id", String(topicId));
  form.append("document", file, cleanName(file.name));
  form.append("caption", ("PERSONAL STORAGE\nFolder: " + (folder || "/")).slice(0,900));

  let response;
  try {
    response = await fetch(
      "https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendDocument",
      { method: "POST", body: form }
    );
  } catch (cause) {
    const error = new Error("Connection from the Cloudflare Worker to Telegram failed: " + String(cause?.message || cause || "network error"));
    error.name = "TelegramNetworkError";
    error.telegramNetworkError = true;
    error.causeMessage = String(cause?.message || cause || "network error").slice(0,500);
    throw error;
  }

  const responseText = await response.text().catch(() => "");
  let data = null;
  try { data = responseText ? JSON.parse(responseText) : null; } catch {}

  if (!response.ok || !data?.ok) {
    const description = data?.description || (responseText ? responseText.slice(0,500) : "Telegram returned an empty response");
    const error = new Error(description || "Telegram upload failed");
    error.name = "TelegramApiError";
    error.telegramErrorCode = Number(data?.error_code || response.status);
    error.telegramHttpStatus = response.status;
    error.retryAfter = Number(data?.parameters?.retry_after || 0);
    error.telegramResponse = responseText.slice(0,1000);
    throw error;
  }

  return data.result;
}
async function api(req, env) {
  const u = new URL(req.url), m = req.method;
  if (m==="GET" && u.pathname==="/") {
    let db="connected"; try { await env.DB.prepare("SELECT 1").first(); } catch { db="error"; }
    return reply({service:"PERSONAL STORAGE API",version:VERSION,status:db==="connected"?"online":"degraded",database:db,
      telegram_configured:!!(env.TELEGRAM_BOT_TOKEN&&env.TELEGRAM_CHAT_ID&&env.TELEGRAM_TOPIC_ID),
      auth_configured:!!(env.VAULT_PASSWORD&&env.SESSION_SECRET)},db==="connected"?200:500);
  }
  if (m==="POST" && u.pathname==="/api/login") {
    const body=await req.json().catch(()=>null);
    if (!env.VAULT_PASSWORD || !env.SESSION_SECRET) return reply({error:"Auth secrets not configured"},500);
    if (body?.password!==env.VAULT_PASSWORD) return reply({error:"Incorrect password"},401);
    return reply({ok:true,token:await issueToken(env),expires_in:SESSION_TTL});
  }

  const publicShareMatch=u.pathname.match(/^\/api\/public\/share\/([A-Za-z0-9_-]{32,80})$/);
  const publicShareDownloadMatch=u.pathname.match(/^\/api\/public\/share\/([A-Za-z0-9_-]{32,80})\/files\/(\d+)$/);
  if(m==="GET"&&publicShareMatch){
    const hash=await hashShareToken(publicShareMatch[1]);
    const share=await env.DB.prepare("SELECT id,expires_at,revoked_at FROM project_share_links WHERE token_hash=?").bind(hash).first();
    if(!share||share.revoked_at||Date.parse(share.expires_at)<=Date.now())return reply({error:"This share link has expired or been revoked."},410);
    // Fetch all shared file metadata in one indexed JOIN instead of an N+1 query loop.
    const fileResult=await env.DB.prepare(
      "SELECT p.id,p.original_filename,p.file_size,p.mime_type FROM project_share_link_files sf JOIN project_files p ON p.id=sf.file_id WHERE sf.share_id=? ORDER BY sf.file_id"
    ).bind(share.id).all();
    return reply({ok:true,expires_at:share.expires_at,files:fileResult.results||[]});
  }
  if(m==="GET"&&publicShareDownloadMatch){
    const hash=await hashShareToken(publicShareDownloadMatch[1]);
    const share=await env.DB.prepare("SELECT id,expires_at,revoked_at FROM project_share_links WHERE token_hash=?").bind(hash).first();
    if(!share||share.revoked_at||Date.parse(share.expires_at)<=Date.now())return reply({error:"This share link has expired or been revoked."},410);
    const fileId=Number(publicShareDownloadMatch[2]);
    const member=await env.DB.prepare("SELECT 1 AS ok FROM project_share_link_files WHERE share_id=? AND file_id=?").bind(share.id,fileId).first();
    if(!member)return reply({error:"This file is not included in this share link."},404);
    const row=await env.DB.prepare("SELECT * FROM project_files WHERE id=?").bind(fileId).first();
    if(!row)return reply({error:"File not found."},404);
    if(Number(row.file_size)>MAX_FILE)return reply({error:"File exceeds the 20 MiB sharing limit."},413);
    const fileBotToken=row.telegram_bot_source==="import"?env.TELEGRAM_IMPORT_BOT_TOKEN:env.TELEGRAM_BOT_TOKEN;
    if(!fileBotToken)return reply({error:"The Telegram bot token for this file source is not configured."},503);
    const infoR=await fetch("https://api.telegram.org/bot"+fileBotToken+"/getFile?file_id="+encodeURIComponent(row.telegram_file_id));
    const info=await infoR.json().catch(()=>null);if(!infoR.ok||!info?.ok||!info.result?.file_path)return reply({error:info?.description||"Telegram getFile failed"},502);
    const fileR=await fetch("https://api.telegram.org/file/bot"+fileBotToken+"/"+info.result.file_path);if(!fileR.ok)return reply({error:"Telegram download failed"},502);
    return new Response(fileR.body,{headers:{"Content-Type":row.mime_type||"application/octet-stream","Content-Disposition":"attachment; filename*=UTF-8''"+encodeURIComponent(row.original_filename),"X-Content-Type-Options":"nosniff","Cache-Control":"no-store"}});
  }
  if (!(await authenticated(req,env))) return reply({error:"Unauthorized"},401);

  // Lightweight cross-device cache revision check: KV only, no D1 reads.
  if(m==="GET"&&u.pathname==="/api/cache-revision"){
    let revision="0";
    if(env.CACHE){try{revision=await env.CACHE.get("ps:v2:revision")||"0";}catch(e){console.warn("CACHE_REVISION_READ_FAILED",String(e?.message||e));}}
    return reply({revision});
  }

  if(m==="GET"&&u.pathname==="/api/usage"){
    const accountId=String(env.CF_ACCOUNT_ID||"").trim();
    const databaseId=String(env.D1_DATABASE_ID||"").trim();
    const analyticsToken=String(env.CF_ANALYTICS_API_TOKEN||"").trim();
    if(!accountId||!databaseId||!analyticsToken){
      return reply({error:"Analytics is not configured. Check CF_ACCOUNT_ID, D1_DATABASE_ID, and CF_ANALYTICS_API_TOKEN."},503);
    }
    const today=new Date().toISOString().slice(0,10); // D1 daily quota follows UTC day boundary.
    const gql=`query {
      viewer {
        accounts(filter: { accountTag: "${accountId}" }) {
          d1AnalyticsAdaptiveGroups(
            limit: 10
            filter: { date_geq: "${today}", date_leq: "${today}", databaseId: "${databaseId}" }
          ) {
            sum { rowsRead }
            dimensions { date databaseId }
          }
        }
      }
    }`;
    const analyticsResponse=await fetch("https://api.cloudflare.com/client/v4/graphql",{
      method:"POST",
      headers:{"Authorization":"Bearer "+analyticsToken,"Content-Type":"application/json"},
      body:JSON.stringify({query:gql})
    });
    const analyticsData=await analyticsResponse.json().catch(()=>null);
    if(!analyticsResponse.ok||analyticsData?.errors?.length){
      console.error("D1_ANALYTICS_QUERY_FAILED",{status:analyticsResponse.status,errors:analyticsData?.errors||null});
      return reply({error:"Failed to retrieve D1 Analytics from Cloudflare."},502);
    }
    const groups=analyticsData?.data?.viewer?.accounts?.[0]?.d1AnalyticsAdaptiveGroups||[];
    const rowsRead=groups.reduce((sum,item)=>sum+Number(item?.sum?.rowsRead||0),0);
    const dailyLimit=5000000;
    const percentage=Math.min(100,Math.max(0,rowsRead/dailyLimit*100));
    return reply({ok:true,rows_read:rowsRead,daily_limit:dailyLimit,remaining:Math.max(0,dailyLimit-rowsRead),percentage,period:"UTC",date:today,updated_at:new Date().toISOString()});
  }

  if(m==="POST"&&u.pathname==="/api/share-links"){
    const body=await req.json().catch(()=>null);
    const displayName=String(body?.display_name||"").trim().slice(0,60);
    if(!displayName)return reply({error:"Share name is required (maximum 60 characters)."},400);
    const ids=[...new Set((Array.isArray(body?.file_ids)?body.file_ids:[]).map(Number).filter(x=>Number.isSafeInteger(x)&&x>0))];
    if(!ids.length||ids.length>100)return reply({error:"Select 1 to 100 files to share."},400);
    const durations={"1h":3600,"6h":21600,"24h":86400,"7d":604800,"30d":2592000};
    const seconds=durations[String(body?.duration||"24h")];if(!seconds)return reply({error:"Invalid share link duration."},400);
    const placeholders=ids.map(()=>"?").join(",");
    const found=await env.DB.prepare("SELECT id,original_filename,file_size FROM project_files WHERE id IN ("+placeholders+")").bind(...ids).all();
    const rows=found.results||[];if(rows.length!==ids.length)return reply({error:"One or more files could not be found."},404);
    const oversized=rows.filter(x=>Number(x.file_size)>MAX_FILE);if(oversized.length)return reply({error:"All shared files must be 20 MiB or smaller. Oversized files: "+oversized.map(x=>x.original_filename).join(", ")},413);
    const tokenBytes=crypto.getRandomValues(new Uint8Array(32));const shareToken=b64(tokenBytes);const tokenHash=await hashShareToken(shareToken);
    const expiresAt=new Date(Date.now()+seconds*1000).toISOString();
    const inserted=await env.DB.prepare("INSERT INTO project_share_links(token_hash,expires_at) VALUES(?,?)").bind(tokenHash,expiresAt).run();
    const shareId=Number(inserted.meta?.last_row_id);if(!shareId)return reply({error:"Failed to create share link."},500);
    const encryptedToken=await encryptShareToken(shareToken,env.SESSION_SECRET);
    await env.DB.prepare("INSERT INTO project_share_link_meta(share_id,display_name,token_ciphertext) VALUES(?,?,?)").bind(shareId,displayName,encryptedToken).run();
    for(const id of ids)await env.DB.prepare("INSERT INTO project_share_link_files(share_id,file_id) VALUES(?,?)").bind(shareId,id).run();
    return reply({ok:true,id:shareId,share_url:"https://hendriseptian.github.io/personal-storage/share.html?t="+shareToken,expires_at:expiresAt,file_count:ids.length});
  }
  if(m==="GET"&&u.pathname==="/api/share-links"){
    const result=await env.DB.prepare("SELECT s.id,s.expires_at,s.created_at,s.revoked_at,m.display_name,COUNT(f.file_id) AS file_count FROM project_share_links s LEFT JOIN project_share_link_meta m ON m.share_id=s.id LEFT JOIN project_share_link_files f ON f.share_id=s.id GROUP BY s.id ORDER BY s.created_at DESC LIMIT 100").all();
    return reply({items:result.results||[]});
  }
  const shareUrlMatch=u.pathname.match(/^\\/api\\/share-links\\/(\\d+)\\/url$/);
  if(m==="GET"&&shareUrlMatch){
    const id=Number(shareUrlMatch[1]);
    const share=await env.DB.prepare("SELECT s.expires_at,s.revoked_at,m.token_ciphertext FROM project_share_links s LEFT JOIN project_share_link_meta m ON m.share_id=s.id WHERE s.id=?").bind(id).first();
    if(!share)return reply({error:"Share link not found."},404);
    if(share.revoked_at||Date.parse(share.expires_at)<=Date.now())return reply({error:"This share link is expired or revoked."},410);
    if(!share.token_ciphertext)return reply({error:"This is an older share link. Its original URL cannot be recovered; create a new share link to enable Copy link."},409);
    try{
      const shareToken=await decryptShareToken(share.token_ciphertext,env.SESSION_SECRET);
      return reply({ok:true,share_url:"https://hendriseptian.github.io/personal-storage/share.html?t="+shareToken});
    }catch(error){
      console.error("SHARE_URL_DECRYPT_FAILED",String(error?.message||error));
      return reply({error:"Could not recover this share URL. Check the Worker SESSION_SECRET configuration."},500);
    }
  }
  const deleteShareHistoryMatch=u.pathname.match(/^\/api\/share-links\/(\d+)\/history$/);
  if(m==="DELETE"&&deleteShareHistoryMatch){
    const id=Number(deleteShareHistoryMatch[1]);
    const share=await env.DB.prepare("SELECT expires_at,revoked_at FROM project_share_links WHERE id=?").bind(id).first();
    if(!share)return reply({error:"Share history not found."},404);
    if(!share.revoked_at&&Date.parse(share.expires_at)>Date.now())return reply({error:"Revoke the active link before deleting its history."},409);
    await env.DB.prepare("DELETE FROM project_share_link_files WHERE share_id=?").bind(id).run();
    await env.DB.prepare("DELETE FROM project_share_link_meta WHERE share_id=?").bind(id).run();
    await env.DB.prepare("DELETE FROM project_share_links WHERE id=?").bind(id).run();
    return reply({ok:true,message:"Share history deleted successfully."});
  }
  const revokeShareMatch=u.pathname.match(/^\/api\/share-links\/(\d+)$/);
  if(m==="DELETE"&&revokeShareMatch){
    const id=Number(revokeShareMatch[1]);
    if(u.searchParams.get("delete")==="1"){
      const share=await env.DB.prepare("SELECT expires_at,revoked_at FROM project_share_links WHERE id=?").bind(id).first();
      if(!share)return reply({error:"Share history not found."},404);
      if(!share.revoked_at&&Date.parse(share.expires_at)>Date.now())return reply({error:"Revoke the active link before deleting its history."},409);
      await env.DB.prepare("DELETE FROM project_share_link_files WHERE share_id=?").bind(id).run();
      await env.DB.prepare("DELETE FROM project_share_link_meta WHERE share_id=?").bind(id).run();
      await env.DB.prepare("DELETE FROM project_share_links WHERE id=?").bind(id).run();
      return reply({ok:true,message:"Share history deleted successfully."});
    }
    const result=await env.DB.prepare("UPDATE project_share_links SET revoked_at=CURRENT_TIMESTAMP WHERE id=? AND revoked_at IS NULL").bind(id).run();
    if(!result.meta?.changes)return reply({error:"Link not found or already revoked."},404);
    return reply({ok:true,message:"Share link revoked successfully."});
  }
  if (m==="GET" && u.pathname==="/api/telegram-import/inbox") {
    const status=(u.searchParams.get("status")||"pending").slice(0,20);
    const r=await env.DB.prepare(`SELECT id,telegram_chat_id,message_thread_id,telegram_message_id,original_filename,mime_type,file_size,caption,telegram_date,status,imported_file_id,received_at
      FROM project_telegram_inbox WHERE status=? ORDER BY received_at DESC,id DESC LIMIT 300`).bind(status).all();
    return reply({items:r.results||[]});
  }
  const telegramInboxRemoveMatch=u.pathname.match(/^\/api\/telegram-import\/inbox\/(\d+)\/remove$/);
  if(m==="POST"&&telegramInboxRemoveMatch){
    const inboxId=Number(telegramInboxRemoveMatch[1]);
    const item=await env.DB.prepare("SELECT id,imported_file_id,original_filename,status FROM project_telegram_inbox WHERE id=?").bind(inboxId).first();
    if(!item)return reply({error:"Telegram inbox item not found."},404);
    if(item.imported_file_id)await env.DB.prepare("DELETE FROM project_files WHERE id=?").bind(item.imported_file_id).run();
    await env.DB.prepare("DELETE FROM project_telegram_inbox WHERE id=?").bind(inboxId).run();
    return reply({ok:true,id:inboxId,filename:item.original_filename,message:"The Telegram Import record and file index have been removed from Personal Storage. The original Telegram message/file remains in Telegram."});
  }
  const telegramInboxDeleteMatch=u.pathname.match(/^\/api\/telegram-import\/inbox\/(\d+)$/);
  if(m==="DELETE"&&telegramInboxDeleteMatch){
    const inboxId=Number(telegramInboxDeleteMatch[1]);
    const item=await env.DB.prepare("SELECT id,telegram_chat_id,telegram_message_id,status,imported_file_id,original_filename FROM project_telegram_inbox WHERE id=?").bind(inboxId).first();
    if(!item)return reply({error:"Telegram inbox item not found."},404);
    const deleteToken=env.TELEGRAM_IMPORT_BOT_TOKEN;
    if(!deleteToken)return reply({error:"TELEGRAM_IMPORT_BOT_TOKEN is not configured."},503);
    const tgResponse=await fetch("https://api.telegram.org/bot"+deleteToken+"/deleteMessage",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({chat_id:item.telegram_chat_id,message_id:item.telegram_message_id})});
    const tg=await tgResponse.json().catch(()=>null);
    if(!tgResponse.ok||!tg?.ok){const reason=tg?.description||"Telegram rejected the message deletion.";return reply({error:"Deletion cancelled. The Telegram message has not been deleted: "+reason,telegram_error_code:tg?.error_code||tgResponse.status},409);}
    if(item.imported_file_id)await env.DB.prepare("DELETE FROM project_files WHERE id=?").bind(item.imported_file_id).run();
    await env.DB.prepare("DELETE FROM project_telegram_inbox WHERE id=?").bind(inboxId).run();
    return reply({ok:true,id:inboxId,filename:item.original_filename,message:"The original message and file were deleted from Telegram. Related data in PERSONAL STORAGE was also deleted."});
  }
  if (m==="POST" && u.pathname==="/api/telegram-import/import") {
    const body=await req.json().catch(()=>null);
    const inboxId=Number(body?.inbox_id);
    if(!Number.isSafeInteger(inboxId)||inboxId<1)return reply({error:"inbox_id is required"},400);
    let folder;
    try { folder=cleanPath(body?.folder_path||""); } catch(e) { return reply({error:e.message},400); }
    const item=await env.DB.prepare("SELECT * FROM project_telegram_inbox WHERE id=?").bind(inboxId).first();
    if(!item)return reply({error:"Telegram inbox item not found"},404);
    const topicRoot=rootForTopic(item.message_thread_id);if(folder!==topicRoot&&!folder.startsWith(topicRoot+"/"))folder=topicRoot;
    if(item.status==="imported"&&item.imported_file_id)return reply({ok:true,already_imported:true,file_id:item.imported_file_id});
    const folderId=await ensureFolder(env.DB,folder);
    const duplicate=await env.DB.prepare("SELECT id FROM project_files WHERE telegram_chat_id=? AND telegram_message_id=? LIMIT 1")
      .bind(item.telegram_chat_id,item.telegram_message_id).first();
    if(duplicate){
      await env.DB.prepare("UPDATE project_telegram_inbox SET status='imported',imported_file_id=? WHERE id=?").bind(duplicate.id,inboxId).run();
      return reply({ok:true,already_imported:true,file_id:duplicate.id});
    }
    const relative=cleanPath(body?.relative_path||item.original_filename);
    const parts=relative.split("/");
    const filename=cleanName(parts.pop()||item.original_filename);
    const targetFolder=cleanPath([folder,...parts].filter(Boolean).join("/"));
    const targetFolderId=targetFolder===folder?folderId:await ensureFolder(env.DB,targetFolder);
    const saved=await env.DB.prepare(`INSERT INTO project_files
      (folder_id,original_filename,relative_path,telegram_file_id,telegram_file_unique_id,telegram_chat_id,telegram_message_id,message_thread_id,mime_type,file_size,caption,telegram_bot_source,status,ai_status,uploaded_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,'import','stored','pending',CURRENT_TIMESTAMP)`)
      .bind(targetFolderId,filename,relative,item.telegram_file_id,item.telegram_file_unique_id,item.telegram_chat_id,item.telegram_message_id,item.message_thread_id,item.mime_type,item.file_size,item.caption||"Imported from Telegram").run();
    const fileId=saved.meta?.last_row_id;
    await env.DB.prepare("UPDATE project_telegram_inbox SET status='imported',imported_file_id=? WHERE id=?").bind(fileId,inboxId).run();
    return reply({ok:true,id:fileId,filename});
  }


  if (m==="DELETE" && u.pathname==="/api/reports") {
    const body=await req.json().catch(()=>null);
    const supplied=String(body?.password||"");
    const expected=String(env.VAULT_PASSWORD||"");
    if(!expected||!supplied||supplied.length>256||supplied!==expected)return reply({error:"Incorrect password. Reports were not deleted."},401);
    const result=await env.DB.prepare("DELETE FROM project_upload_errors").run();
    return reply({ok:true,deleted:result.meta?.changes||0,message:"All upload failure reports deleted. Telegram files and the file index were not affected."});
  }
  if (m==="GET" && u.pathname==="/api/reports") {
    const r=await env.DB.prepare("SELECT e.id,e.job_id,e.relative_path,e.error_message,e.attempt_count,e.status,e.created_at,'' folder_path FROM project_upload_errors e ORDER BY e.created_at DESC,e.id DESC LIMIT 500").all();;
    return reply({reports:r.results||[]});
  }
  if (m==="POST" && u.pathname==="/api/reports") {
    const body=await req.json().catch(()=>null);
    if(!body?.relative_path||!body?.error_message)return reply({error:"relative_path and error_message are required"},400);
    try{
      const relative=cleanPath(body.relative_path);
      const folder=cleanPath(body.folder_path||"");
      const message=String(body.error_message).slice(0,1500);
      await env.DB.prepare("INSERT INTO project_upload_errors(job_id,relative_path,error_message,attempt_count,status) VALUES(NULL,?,?,1,'failed')").bind([folder,relative].filter(Boolean).join("/")||relative,message).run();
      return reply({ok:true});
    }catch(e){return reply({error:e.message||"Could not save report"},400);}
  }
  if (m==="GET" && u.pathname==="/api/stats") {
    // Archived records remain stored but are excluded from active workspace totals.
    const [f,d]=await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS total_files, COALESCE(SUM(file_size),0) AS storage_bytes, COALESCE(SUM(CASE WHEN ai_status='classified' THEN 1 ELSE 0 END),0) AS ai_processed FROM project_files p LEFT JOIN project_folders pf ON pf.id=p.folder_id WHERE p.archived_at IS NULL AND pf.archived_at IS NULL").first(),
      env.DB.prepare("SELECT COUNT(*) AS total_folders FROM project_folders WHERE archived_at IS NULL").first()
    ]);
    return reply({total_files:f.total_files,total_folders:d.total_folders,storage_bytes:f.storage_bytes,ai_processed:f.ai_processed});
  }
  if (m==="GET" && u.pathname==="/api/folders") {
    // Storage roots are provisioned when the storage spaces are created.
    // Do not INSERT/SELECT them on every page load.
    // Aggregate file counts once instead of running a correlated count per folder.
    const r=await env.DB.prepare(
      "SELECT f.*, COALESCE(fc.file_count,0) AS file_count FROM project_folders f LEFT JOIN (SELECT p.folder_id, COUNT(*) AS file_count FROM project_files p LEFT JOIN project_folders pf ON pf.id=p.folder_id WHERE p.folder_id IS NOT NULL AND p.archived_at IS NULL AND pf.archived_at IS NULL GROUP BY p.folder_id) fc ON fc.folder_id=f.id WHERE f.archived_at IS NULL ORDER BY f.folder_path"
    ).all();
    return reply({folders:r.results||[]});
  }

  if(m==="POST"&&u.pathname==="/api/rename"){
    const body=await req.json().catch(()=>null),kind=String(body?.kind||""),newName=cleanName(body?.new_name||"").trim();
    if(!newName||newName==="."||newName===".."||newName.length>180)return reply({error:"Invalid name (maximum 180 characters)."},400);
    if(kind==="file"){
      const id=Number(body?.id);if(!Number.isSafeInteger(id)||id<1)return reply({error:"Invalid file ID."},400);
      const row=await env.DB.prepare("SELECT id,folder_id,relative_path FROM project_files WHERE id=?").bind(id).first();if(!row)return reply({error:"File not found."},404);
      const rel=String(row.relative_path||"").replace(/\\/g,"/"),parts=rel.split("/");parts[parts.length-1]=newName;const next=parts.join("/");
      const dup=await env.DB.prepare("SELECT id FROM project_files WHERE folder_id IS ? AND original_filename=? AND id<>?").bind(row.folder_id,newName,id).first();if(dup)return reply({error:"A file with that name already exists in the destination folder."},409);
      await env.DB.prepare("UPDATE project_files SET original_filename=?,relative_path=? WHERE id=?").bind(newName,next,id).run();
      await env.DB.prepare("UPDATE project_telegram_inbox SET original_filename=? WHERE imported_file_id=?").bind(newName,id).run();
      return reply({ok:true,message:"File renamed successfully.",id,new_name:newName});
    }
    if(kind==="folder"){
      let path;try{path=cleanPath(body?.path||"");}catch(e){return reply({error:e.message},400);}
      if(!path||Object.prototype.hasOwnProperty.call(STORAGE_TOPICS,path))return reply({error:"Main storage roots cannot be renamed."},400);
      const current=await env.DB.prepare("SELECT * FROM project_folders WHERE folder_path=?").bind(path).first();if(!current)return reply({error:"Folder not found."},404);
      const parentPath=path.split("/").slice(0,-1).join("/"),nextPath=cleanPath([parentPath,newName].filter(Boolean).join("/"));
      const exists=await env.DB.prepare("SELECT id FROM project_folders WHERE folder_path=? AND id<>?").bind(nextPath,current.id).first();if(exists)return reply({error:"A folder with that name already exists."},409);
      const descendants=await env.DB.prepare("SELECT id,folder_path,folder_name,parent_id FROM project_folders WHERE folder_path=? OR folder_path LIKE ? ORDER BY LENGTH(folder_path)").bind(path,path+"/%").all();
      const rows=descendants.results||[];
      for(const item of rows){const suffix=item.folder_path===path?"":item.folder_path.slice(path.length);const updated=nextPath+suffix;const parent=updated.split("/").slice(0,-1).join("/");const parentRow=parent?await env.DB.prepare("SELECT id FROM project_folders WHERE folder_path=?").bind(parent===path?nextPath:parent).first():null;await env.DB.prepare("UPDATE project_folders SET folder_path=?,folder_name=?,parent_id=? WHERE id=?").bind(updated,item.id===current.id?newName:item.folder_name,item.id===current.id?current.parent_id:(parentRow?.id??item.parent_id),item.id).run();}
      return reply({ok:true,message:"Folder name and its entire internal structure updated successfully.",path:nextPath});
    }
    return reply({error:"Invalid rename type."},400);
  }
  if(m==="POST"&&u.pathname==="/api/move"){
    const body=await req.json().catch(()=>null),kind=String(body?.kind||"");
    let target;try{target=cleanPath(body?.target_folder||"");}catch(e){return reply({error:e.message},400);}
    const targetRoot=storageRoot(target),targetTopic=topicForFolder(target);
    await ensureFolder(env.DB,target);
    let files=[],folderRows=[],sourcePath="",newFolderPath="";
    if(kind==="file"){
      const ids=[...new Set((Array.isArray(body?.ids)?body.ids:[body?.id]).map(Number).filter(x=>Number.isSafeInteger(x)&&x>0))];
      if(!ids.length||ids.length>100)return reply({error:"Select 1 to 100 files."},400);
      const found=await env.DB.prepare("SELECT p.*,f.folder_path FROM project_files p LEFT JOIN project_folders f ON f.id=p.folder_id WHERE p.id IN ("+ids.map(()=>"?").join(",")+")").bind(...ids).all();files=found.results||[];
      if(files.length!==ids.length)return reply({error:"One or more files could not be found."},404);
    }else if(kind==="folder"){
      try{sourcePath=cleanPath(body?.source_path||"");}catch(e){return reply({error:e.message},400);}
      if(!sourcePath||Object.prototype.hasOwnProperty.call(STORAGE_TOPICS,sourcePath))return reply({error:"Main storage roots cannot be moved."},400);
      if(target===sourcePath||target.startsWith(sourcePath+"/"))return reply({error:"A folder cannot be moved into itself or one of its subfolders."},400);
      const source=await env.DB.prepare("SELECT * FROM project_folders WHERE folder_path=?").bind(sourcePath).first();if(!source)return reply({error:"Folder not found."},404);
      const folderResult=await env.DB.prepare("SELECT * FROM project_folders WHERE folder_path=? OR folder_path LIKE ? ORDER BY LENGTH(folder_path)").bind(sourcePath,sourcePath+"/%").all();folderRows=folderResult.results||[];
      newFolderPath=cleanPath([target,source.folder_name].filter(Boolean).join("/"));
      const collision=await env.DB.prepare("SELECT id FROM project_folders WHERE folder_path=?").bind(newFolderPath).first();if(collision)return reply({error:"A folder with the same name already exists in the destination."},409);
      const folderIds=folderRows.map(x=>x.id);if(folderIds.length){const fr=await env.DB.prepare("SELECT p.*,f.folder_path FROM project_files p JOIN project_folders f ON f.id=p.folder_id WHERE f.id IN ("+folderIds.map(()=>"?").join(",")+")").bind(...folderIds).all();files=fr.results||[];}
    }else return reply({error:"Invalid move type."},400);
    const movingIds=new Set(files.map(x=>Number(x.id)));
    if(kind==="file"&&files.some(x=>x.folder_path===target))return reply({ok:true,moved:0,message:"Files are already in the destination folder."});
    const oldRoot=files.length?storageRoot(files[0].folder_path):storageRoot(sourcePath);
    const cross=oldRoot!==targetRoot;
    if(cross){
      const copied=[];
      const botFor=row=>row.telegram_bot_source==="import"?env.TELEGRAM_IMPORT_BOT_TOKEN:env.TELEGRAM_BOT_TOKEN;
      if(files.some(row=>!botFor(row)))return reply({error:"The source bot token is unavailable. No files were deleted."},503);
      // Copy a small number of Telegram messages concurrently. This is much faster
      // than one-by-one copying while keeping Worker and Telegram load controlled.
      const batchSize=3;
      for(let i=0;i<files.length;i+=batchSize){
        const batch=files.slice(i,i+batchSize);
        const results=await Promise.all(batch.map(async row=>{
          try{
            const botToken=botFor(row);
            const response=await fetch("https://api.telegram.org/bot"+botToken+"/copyMessage",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({chat_id:row.telegram_chat_id||env.TELEGRAM_CHAT_ID,from_chat_id:row.telegram_chat_id||env.TELEGRAM_CHAT_ID,message_id:Number(row.telegram_message_id),message_thread_id:targetTopic})});
            const data=await response.json().catch(()=>null);
            return {row,data,ok:!!(response.ok&&data?.ok&&data.result?.message_id)};
          }catch(error){return {row,data:{description:error?.message||"Network error"},ok:false};}
        }));
        for(const result of results)if(result.ok)copied.push({row:result.row,message:result.data.result});
        const failed=results.find(result=>!result.ok);
        if(failed){
          const cleanupResults=await Promise.all(copied.map(async item=>{
            try{
              const response=await fetch("https://api.telegram.org/bot"+botFor(item.row)+"/deleteMessage",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({chat_id:item.message.chat?.id||item.row.telegram_chat_id||env.TELEGRAM_CHAT_ID,message_id:item.message.message_id})});
              const data=await response.json().catch(()=>null);return !!(response.ok&&data?.ok);
            }catch{return false;}
          }));
          const rollbackFailures=cleanupResults.filter(ok=>!ok).length;
          return reply({error:"Move cancelled at file "+failed.row.original_filename+". Telegram: "+(failed.data?.description||"copyMessage failed")+". The source file was not deleted."+(rollbackFailures?(" However, "+rollbackFailures+" temporary copies could not be cleaned up."): " Temporary copies were cleaned up.")},502);
        }
      }
      // Only update metadata after every Telegram copy has succeeded.
      for(const item of copied){
        const msg=item.message,media=msg.document||msg.video||msg.audio||msg.animation||msg.voice||msg.video_note||msg.sticker||(Array.isArray(msg.photo)?msg.photo[msg.photo.length-1]:{})||{},newFileId=media.file_id||item.row.telegram_file_id,newUnique=media.file_unique_id||item.row.telegram_file_unique_id;
        await env.DB.prepare("UPDATE project_files SET telegram_message_id=?,message_thread_id=?,telegram_file_id=?,telegram_file_unique_id=?,telegram_chat_id=? WHERE id=?").bind(msg.message_id,targetTopic,newFileId,newUnique,msg.chat?.id||item.row.telegram_chat_id,item.row.id).run();
        await env.DB.prepare("UPDATE project_telegram_inbox SET telegram_message_id=?,message_thread_id=?,telegram_file_id=?,telegram_file_unique_id=?,telegram_chat_id=? WHERE imported_file_id=?").bind(msg.message_id,targetTopic,newFileId,newUnique,msg.chat?.id||item.row.telegram_chat_id,item.row.id).run();
      }
      // Remove source Telegram messages only after all copies and metadata updates succeeded.
      for(const item of copied){
        const botToken=botFor(item.row);
        const del=await fetch("https://api.telegram.org/bot"+botToken+"/deleteMessage",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({chat_id:item.row.telegram_chat_id||env.TELEGRAM_CHAT_ID,message_id:Number(item.row.telegram_message_id)})});
        const dd=await del.json().catch(()=>null);if(!del.ok||!dd?.ok)console.warn("MOVE_SOURCE_CLEANUP_FAILED",item.row.id,dd?.description);
      }
    }
    if(kind==="file"){
      const destId=await ensureFolder(env.DB,target);
      for(const row of files)await env.DB.prepare("UPDATE project_files SET folder_id=? WHERE id=?").bind(destId,row.id).run();
    }else{
      const parentId=await ensureFolder(env.DB,target);
      for(const item of folderRows){
        const suffix=item.folder_path===sourcePath?"":item.folder_path.slice(sourcePath.length);
        const updated=newFolderPath+suffix,parent=updated.split("/").slice(0,-1).join("/");
        const parentRow=parent?await env.DB.prepare("SELECT id FROM project_folders WHERE folder_path=?").bind(parent===newFolderPath?target:parent).first():null;
        await env.DB.prepare("UPDATE project_folders SET folder_path=?,parent_id=? WHERE id=?").bind(updated,item.id===folderRows[0].id?parentId:(parentRow?.id??item.parent_id),item.id).run();
      }
    }
    return reply({ok:true,moved:files.length,path:kind==="folder"?newFolderPath:target,cross_storage:cross,message:cross?"File moved to the destination Telegram topic.":"Location updated successfully."});
  }
  if (m==="POST" && u.pathname==="/api/folders") {
    const body=await req.json().catch(()=>null); if (!body?.path) return reply({error:"path is required"},400);
    try { const path=cleanPath(body.path); const id=await ensureFolder(env.DB,path); return reply({ok:true,id,path}); }
    catch(e) { return reply({error:e.message},400); }
  }
  if (m==="DELETE" && u.pathname==="/api/folders") {
    const authBody=await req.json().catch(()=>null);
    const supplied=String(authBody?.password||"");
    const expected=String(env.VAULT_PASSWORD||"");
    if(!expected||!supplied||supplied.length>256||supplied!==expected){
      return reply({error:"Incorrect password. Folder was not deleted."},401);
    }
    const raw=u.searchParams.get("path")||"";
    let path; try { path=cleanPath(raw); } catch(e) { return reply({error:e.message},400); }
    if (!path) return reply({error:"The root folder cannot be deleted."},400);
    if(Object.prototype.hasOwnProperty.call(STORAGE_TOPICS,path))return reply({error:"Main storage roots cannot be deleted."},400);
    const folder=await env.DB.prepare("SELECT id,folder_path FROM project_folders WHERE folder_path=?").bind(path).first();
    if(!folder) return reply({error:"Folder not found."},404);
    const descendants=await env.DB.prepare("SELECT id,folder_path FROM project_folders WHERE folder_path=? OR folder_path LIKE ? ORDER BY LENGTH(folder_path) DESC").bind(path,path+"/%").all();
    const folderRows=descendants.results||[];
    const folderIds=folderRows.map(x=>x.id);
    if(!folderIds.length)return reply({error:"Folder not found."},404);
    const placeholders=folderIds.map(()=>"?").join(",");
    const filesResult=await env.DB.prepare("SELECT id,telegram_chat_id,telegram_message_id,telegram_bot_source,original_filename,folder_id FROM project_files WHERE folder_id IN ("+placeholders+") ORDER BY id").bind(...folderIds).all();
    const fileRows=filesResult.results||[];
    let deletedFiles=0; const failed=[];
    for(const row of fileRows){
      try{
        const deleteToken=row.telegram_bot_source==="import"?env.TELEGRAM_IMPORT_BOT_TOKEN:env.TELEGRAM_BOT_TOKEN;
        if(!deleteToken)throw new Error("The Telegram bot token for this file source is not configured.");
        const tgResponse=await fetch("https://api.telegram.org/bot"+deleteToken+"/deleteMessage",{
          method:"POST",headers:{"Content-Type":"application/json"},
          body:JSON.stringify({chat_id:row.telegram_chat_id,message_id:row.telegram_message_id})
        });
        const tg=await tgResponse.json().catch(()=>null);
        if(!tgResponse.ok||!tg?.ok)throw new Error(tg?.description||"Telegram rejected the message deletion.");
        await env.DB.prepare("DELETE FROM project_files WHERE id=?").bind(row.id).run();
        deletedFiles++;
      }catch(e){
        failed.push({filename:row.original_filename,error:e.message||"Delete failed"});
      }
    }
    let deletedFolders=0;
    for(const f of folderRows){
      const remaining=await env.DB.prepare("SELECT COUNT(*) n FROM project_files WHERE folder_id=?").bind(f.id).first();
      const child=await env.DB.prepare("SELECT COUNT(*) n FROM project_folders WHERE parent_id=?").bind(f.id).first();
      if(Number(remaining?.n||0)===0&&Number(child?.n||0)===0){
        await env.DB.prepare("DELETE FROM project_folders WHERE id=?").bind(f.id).run();
        deletedFolders++;
      }
    }
    const complete=failed.length===0;
    return reply({
      ok:complete,
      message:complete
        ?"Folder and all its contents deleted successfully."
        :"Some files could not be deleted from Telegram. Failed files and their parent folders were retained.",
      path,deleted_files:deletedFiles,deleted_folders:deletedFolders,
      failed_files:failed.length,failures:failed.slice(0,30)
    },complete?200:207);
  }
  if(m==="GET"&&u.pathname==="/api/archive"){
    const [folders,files]=await Promise.all([
      env.DB.prepare("SELECT f.id,f.folder_name,f.folder_path,f.archived_at,(SELECT COUNT(*) FROM project_files p JOIN project_folders pf ON pf.id=p.folder_id WHERE (pf.folder_path=f.folder_path OR substr(pf.folder_path,1,length(f.folder_path)+1)=f.folder_path||'/')) AS file_count FROM project_folders f WHERE f.archived_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM project_folders parent WHERE parent.archived_at IS NOT NULL AND parent.folder_path<>f.folder_path AND substr(f.folder_path,1,length(parent.folder_path)+1)=parent.folder_path||'/') ORDER BY f.archived_at DESC,f.folder_path").all(),
      env.DB.prepare("SELECT p.id,p.original_filename,p.file_size,p.uploaded_at,p.archived_at,f.folder_path FROM project_files p LEFT JOIN project_folders f ON f.id=p.folder_id WHERE p.archived_at IS NOT NULL AND (f.archived_at IS NULL OR f.id IS NULL) ORDER BY p.archived_at DESC,p.id DESC LIMIT 500").all()
    ]);
    return reply({folders:folders.results||[],files:files.results||[]});
  }
  const archiveFileMatch=u.pathname.match(/^\/api\/archive\/files\/(\d+)$/);
  if(m==="POST"&&archiveFileMatch){
    const id=Number(archiveFileMatch[1]);
    const result=await env.DB.prepare("UPDATE project_files SET archived_at=CURRENT_TIMESTAMP WHERE id=? AND archived_at IS NULL").bind(id).run();
    if(!result.meta?.changes)return reply({error:"File not found or already archived."},404);
    return reply({ok:true,id,message:"File moved to Archive."});
  }
  const archiveFolderMatch=u.pathname.match(/^\/api\/archive\/folders\/(\d+)$/);
  if(m==="POST"&&archiveFolderMatch){
    const id=Number(archiveFolderMatch[1]);
    const folder=await env.DB.prepare("SELECT id,folder_path FROM project_folders WHERE id=? AND archived_at IS NULL").bind(id).first();
    if(!folder)return reply({error:"Folder not found or already archived."},404);
    if(Object.prototype.hasOwnProperty.call(STORAGE_TOPICS,folder.folder_path))return reply({error:"Main storage roots cannot be archived."},400);
    await env.DB.prepare("UPDATE project_folders SET archived_at=CURRENT_TIMESTAMP WHERE folder_path=? OR substr(folder_path,1,length(?)+1)=?||'/'").bind(folder.folder_path,folder.folder_path,folder.folder_path).run();
    await env.DB.prepare("UPDATE project_files SET archived_at=CURRENT_TIMESTAMP WHERE folder_id IN (SELECT id FROM project_folders WHERE folder_path=? OR substr(folder_path,1,length(?)+1)=?||'/') AND archived_at IS NULL").bind(folder.folder_path,folder.folder_path,folder.folder_path).run();
    return reply({ok:true,id,path:folder.folder_path,message:"Folder, including all subfolders and files, archived successfully."});
  }
  const restoreFileMatch=u.pathname.match(/^\/api\/archive\/files\/(\d+)\/restore$/);
  if(m==="POST"&&restoreFileMatch){
    const id=Number(restoreFileMatch[1]);
    const result=await env.DB.prepare("UPDATE project_files SET archived_at=NULL WHERE id=? AND archived_at IS NOT NULL").bind(id).run();
    if(!result.meta?.changes)return reply({error:"Archived file not found."},404);
    return reply({ok:true,id,message:"File restored successfully."});
  }
  const restoreFolderMatch=u.pathname.match(/^\/api\/archive\/folders\/(\d+)\/restore$/);
  if(m==="POST"&&restoreFolderMatch){
    const id=Number(restoreFolderMatch[1]);
    const folder=await env.DB.prepare("SELECT id,folder_path FROM project_folders WHERE id=? AND archived_at IS NOT NULL").bind(id).first();
    if(!folder)return reply({error:"Archived folder not found."},404);
    await env.DB.prepare("UPDATE project_folders SET archived_at=NULL WHERE folder_path=? OR substr(folder_path,1,length(?)+1)=?||'/'").bind(folder.folder_path,folder.folder_path,folder.folder_path).run();
    await env.DB.prepare("UPDATE project_files SET archived_at=NULL WHERE folder_id IN (SELECT id FROM project_folders WHERE folder_path=? OR substr(folder_path,1,length(?)+1)=?||'/')").bind(folder.folder_path,folder.folder_path,folder.folder_path).run();
    return reply({ok:true,id,path:folder.folder_path,message:"Folder, including all contents and subfolders, restored successfully."});
  }

  if (m==="GET" && u.pathname==="/api/files") {
    const q=(u.searchParams.get("q")||"").slice(0,150), folder=(u.searchParams.get("folder")||"").slice(0,500);
    let sql="SELECT p.id,p.original_filename,p.relative_path,p.mime_type,p.file_size,p.caption,p.status,p.ai_status,p.uploaded_at,p.telegram_bot_source,p.telegram_chat_id,p.telegram_message_id,f.folder_path FROM project_files p LEFT JOIN project_folders f ON f.id=p.folder_id WHERE p.archived_at IS NULL AND (f.archived_at IS NULL OR f.id IS NULL)";
    const args=[]; if(q){sql+=" AND (p.original_filename LIKE ? OR p.relative_path LIKE ? OR p.caption LIKE ?)";args.push("%"+q+"%","%"+q+"%","%"+q+"%");}
    if(folder){sql+=" AND f.folder_path=?";args.push(folder);}
    sql+=" ORDER BY p.uploaded_at DESC LIMIT 200";
    const r=await env.DB.prepare(sql).bind(...args).all();
    const files=(r.results||[]).map(row=>{
      const chat=String(row.telegram_chat_id||"");
      const internalChat=chat.startsWith("-100")?chat.slice(4):"";
      const message=Number(row.telegram_message_id||0);
      return {...row,telegram_open_url:internalChat&&message?"https://t.me/c/"+internalChat+"/"+message:null};
    });
    return reply({files});
  }
  if (m==="POST" && u.pathname==="/api/upload") {
    if (!env.TELEGRAM_BOT_TOKEN||!env.TELEGRAM_CHAT_ID) return reply({error:"Telegram config incomplete"},503);
    let form=null, formParseError=null;
    try { form=await req.formData(); } catch(parseError) { formParseError=String(parseError?.message||parseError); }
    const candidates=form?[...form.getAll("file"),...form.getAll("files"),...form.getAll("upload")]:[];
    // Accept standard File/Blob values from Safari and other mobile browsers.
    // Some browser File wrappers expose stream() without exposing arrayBuffer().
    const file=candidates.find(item=>item&&typeof item==="object"&&Number.isFinite(Number(item.size))&&Number(item.size)>=0&&(item instanceof Blob||typeof item.arrayBuffer==="function"||typeof item.stream==="function"))||null;
    if (!file) {
      console.error("PERSONAL_STORAGE_UPLOAD_FORM_INVALID",{content_type:req.headers.get("content-type"),form_keys:form?[...form.keys()]:[],form_parse_error:formParseError});
      return reply({error:"The uploaded file could not be read. Please select it again and retry.",error_type:"InvalidUploadForm",form_keys:form?[...form.keys()]:[],form_parse_error:formParseError},400);
    }

    const originalName=String(file.name||form.get("filename")||"upload.bin");
    const uploadRelativeName=String(form.get("relative_path")||originalName).split(/[\\/]/).pop();
    if (/\.bak$/i.test(uploadRelativeName)) return reply({ok:true,skipped:true,reason:"excluded_extension",filename:uploadRelativeName});
    if (file.size<1||file.size>MAX_FILE) return reply({error:"Maximum upload size is 20 MB"},413);
    try {
      const baseFolder=cleanPath(form.get("folder_path")||"");
      const relative=cleanPath(form.get("relative_path")||originalName);
      const pathParts=relative.split("/");
      const relativeName=cleanName(pathParts[pathParts.length-1]||originalName);
      const relativeDirs=pathParts.slice(0,-1);
      const folder=cleanPath([baseFolder,...relativeDirs].filter(Boolean).join("/"));
      const folderId=await ensureFolder(env.DB,folder);

      // Prevent duplicate uploads at the same relative path and size.
      const duplicate=await env.DB.prepare(
        "SELECT id,original_filename FROM project_files WHERE relative_path=? AND file_size=? AND IFNULL(folder_id,0)=IFNULL(?,0) LIMIT 1"
      ).bind(relative,file.size,folderId).first();
      if(duplicate) return reply({ok:false,duplicate:true,skipped:true,error:"Duplikat: file dengan lokasi dan ukuran yang sama sudah tersimpan.",existing_id:duplicate.id,filename:relativeName},409);

      // Reserve a global slot shared by every browser tab, device and storage topic.
      // The 3.2s interval targets ~18.75 messages/minute, below Telegram's
      // group guidance of 20 messages/minute. Telegram 429 cooldowns are global too.
      await reserveTelegramUploadSlot(env.DB);
      const uploadFile=new File([file],relativeName,{type:file.type||"application/octet-stream"});
      const topicId=topicForFolder(baseFolder||folder);
      const msg=await telegramUpload(env,uploadFile,folder,topicId), doc=msg.document;
      if(!doc?.file_id) throw new Error("Telegram did not return file_id");
      const saved=await env.DB.prepare(`INSERT INTO project_files(folder_id,original_filename,relative_path,telegram_file_id,telegram_file_unique_id,telegram_chat_id,telegram_message_id,message_thread_id,mime_type,file_size,caption,status,ai_status,uploaded_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'stored','pending',CURRENT_TIMESTAMP)`)
        .bind(folderId,relativeName,relative,doc.file_id,doc.file_unique_id||null,String(msg.chat.id),msg.message_id,msg.message_thread_id||Number(env.TELEGRAM_TOPIC_ID),doc.mime_type||file.type||"application/octet-stream",doc.file_size||file.size,String(form.get("caption")||"").slice(0,500)).run();
      // Explicitly invalidate all devices' metadata caches only after both Telegram
      // sendDocument and the D1 index insert have succeeded.
      if(env.CACHE){
        try{
          const revision=crypto.randomUUID();
          await env.CACHE.put("ps:v2:revision",revision);
          console.info("PERSONAL_STORAGE_UPLOAD_INDEXED_AND_CACHE_INVALIDATED",{file_id:saved.meta?.last_row_id||null,folder,revision});
        }catch(cacheError){
          console.warn("PERSONAL_STORAGE_UPLOAD_CACHE_INVALIDATION_FAILED",{file_id:saved.meta?.last_row_id||null,error:String(cacheError?.message||cacheError)});
        }
      }
      return reply({ok:true,id:saved.meta?.last_row_id||null,filename:cleanName(originalName),telegram_message_id:msg.message_id,file_size:doc.file_size||file.size});
    } catch(e) {
      const diagnostic = {
        event: "upload_failed",
        error_name: String(e?.name || "Error"),
        error_message: String(e?.message || "Upload failed").slice(0,1000),
        telegram_error_code: Number(e?.telegramErrorCode || 0) || null,
        telegram_http_status: Number(e?.telegramHttpStatus || 0) || null,
        retry_after: Number(e?.retryAfter || 0) || null,
        network_error: !!e?.telegramNetworkError,
        cause_message: String(e?.causeMessage || "").slice(0,500) || null,
        telegram_response: String(e?.telegramResponse || "").slice(0,1000) || null,
        stack: String(e?.stack || "").slice(0,2000)
      };
      console.error("PERSONAL_STORAGE_UPLOAD_FAILED", diagnostic);
      if(e.retryAfter>0) {
        try { await applyTelegramCooldown(env.DB,e.retryAfter); }
        catch(cooldownError) { console.error("TELEGRAM_COOLDOWN_SAVE_FAILED",String(cooldownError?.message||cooldownError)); }
        return reply({
        error:e.message || "Telegram rate limit",
        error_type:e.name || "TelegramApiError",
        retry_after:e.retryAfter,
        telegram_error_code:e.telegramErrorCode || 429,
        telegram_http_status:e.telegramHttpStatus || 429
        },429);
      }
      return reply({
        error:e.message || "Upload failed",
        error_type:e.name || "UploadError",
        telegram_error_code:e.telegramErrorCode || null,
        telegram_http_status:e.telegramHttpStatus || null,
        network_error:!!e.telegramNetworkError
      },502);
    }
  }
  const deleteMatch=u.pathname.match(/^\/api\/files\/(\d+)\/delete$/);
  if(m==="POST"&&deleteMatch){
    const id=Number(deleteMatch[1]);
    const row=await env.DB.prepare("SELECT id,telegram_chat_id,telegram_message_id,telegram_bot_source,original_filename FROM project_files WHERE id=?").bind(id).first();
    if(!row)return reply({error:"File not found in the database."},404);
    const deleteToken=row.telegram_bot_source==="import"?env.TELEGRAM_IMPORT_BOT_TOKEN:env.TELEGRAM_BOT_TOKEN;
    if(!deleteToken)return reply({error:"The Telegram bot token for this file source is not configured."},503);
    const tgResponse=await fetch("https://api.telegram.org/bot"+deleteToken+"/deleteMessage",{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({chat_id:row.telegram_chat_id,message_id:row.telegram_message_id})
    });
    const tg=await tgResponse.json().catch(()=>null);
    if(!tgResponse.ok||!tg?.ok){
      const reason=tg?.description||"Telegram rejected the message deletion.";
      return reply({error:"File was not deleted. Telegram: "+reason,telegram_error_code:tg?.error_code||tgResponse.status},409);
    }
    await env.DB.prepare("DELETE FROM project_files WHERE id=?").bind(id).run();
    return reply({ok:true,message:"File deleted from Telegram and the D1 index.",id,filename:row.original_filename});
  }
  const previewMatch = u.pathname.match(new RegExp('^/api/files/(\\d+)/preview$'));
  if(m==="GET"&&previewMatch){
    const row=await env.DB.prepare("SELECT * FROM project_files WHERE id=?").bind(Number(previewMatch[1])).first();
    if(!row)return reply({error:"File not found"},404);
    if(Number(row.file_size)>MAX_FILE)return reply({error:"File exceeds 20 MB preview limit"},413);
    const ext=(row.original_filename.split(".").pop()||"").toLowerCase();
    const allowedTypes={pdf:"application/pdf",jpg:"image/jpeg",jpeg:"image/jpeg",png:"image/png",gif:"image/gif",webp:"image/webp",bmp:"image/bmp"};
    const contentType=allowedTypes[ext];if(!contentType)return reply({error:"Preview hanya tersedia untuk PDF dan gambar JPG, PNG, GIF, WEBP, BMP."},415);
    const fileBotToken=row.telegram_bot_source==="import"?env.TELEGRAM_IMPORT_BOT_TOKEN:env.TELEGRAM_BOT_TOKEN;
    if(!fileBotToken)return reply({error:"The Telegram bot token for this file source is not configured."},503);
    const infoR=await fetch("https://api.telegram.org/bot"+fileBotToken+"/getFile?file_id="+encodeURIComponent(row.telegram_file_id));
    const info=await infoR.json().catch(()=>null);if(!infoR.ok||!info?.ok||!info.result?.file_path)return reply({error:info?.description||"Telegram getFile failed"},502);
    const fileR=await fetch("https://api.telegram.org/file/bot"+fileBotToken+"/"+info.result.file_path);if(!fileR.ok)return reply({error:"Telegram download failed"},502);
    return new Response(fileR.body,{headers:{"Content-Type":contentType,"Content-Disposition":"inline; filename*=UTF-8''"+encodeURIComponent(row.original_filename),"X-Content-Type-Options":"nosniff","Content-Security-Policy":"sandbox","Cache-Control":"no-store"}});
  }
  const match=u.pathname.match(/^\/api\/files\/(\d+)\/download$/);
  if(m==="GET"&&match){
    const row=await env.DB.prepare("SELECT * FROM project_files WHERE id=?").bind(Number(match[1])).first();
    if(!row)return reply({error:"File not found"},404);
    if(Number(row.file_size)>MAX_FILE)return reply({error:"File exceeds 20 MB download limit"},413);
    const fileBotToken=row.telegram_bot_source==="import"?env.TELEGRAM_IMPORT_BOT_TOKEN:env.TELEGRAM_BOT_TOKEN;
    if(!fileBotToken)return reply({error:"The Telegram bot token for this file source is not configured."},503);
    const infoR=await fetch("https://api.telegram.org/bot"+fileBotToken+"/getFile?file_id="+encodeURIComponent(row.telegram_file_id));
    const info=await infoR.json().catch(()=>null);
    if(!infoR.ok||!info?.ok||!info.result?.file_path)return reply({error:info?.description||"Telegram getFile failed"},502);
    const fileR=await fetch("https://api.telegram.org/file/bot"+fileBotToken+"/"+info.result.file_path);
    if(!fileR.ok)return reply({error:"Telegram download failed"},502);
    return new Response(fileR.body,{headers:{"Content-Type":row.mime_type||"application/octet-stream","Content-Disposition":"attachment; filename*=UTF-8''"+encodeURIComponent(row.original_filename),"Cache-Control":"no-store"}});
  }
  return reply({error:"Not found"},404);
}
export default { async fetch(req,env) {
  const origin=req.headers.get("Origin")||"", allowed=allowedOrigin(env);
  if (req.method==="POST" && new URL(req.url).pathname==="/api/telegram-import/webhook") return await telegramImportWebhook(req,env);
  if(req.method==="OPTIONS") return origin===allowed?new Response(null,{status:204,headers:cors(origin,env)}):new Response(null,{status:403});
  if(origin && origin!==allowed) return reply({error:"Origin not allowed"},403);
  const requestUrl=new URL(req.url);
  const cacheEnabled=!!env.CACHE;
  const cacheable=req.method==="GET"&&isPersistentCacheRoute(requestUrl)&&cacheEnabled;
  const revisionKey="ps:v2:revision";
  let cacheKey="";
  if(cacheable&&await authenticated(req,env)){
    try{
      const revision=await env.CACHE.get(revisionKey)||"0";
      cacheKey="ps:v2:r"+revision+":"+requestUrl.pathname+requestUrl.search;
      const cached=await env.CACHE.get(cacheKey);
      if(cached){
        console.info("PERSONAL_STORAGE_KV_HIT",{route:requestUrl.pathname,cache:"persistent"});
        const h=new Headers({"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"});
        for(const [k,v] of Object.entries(cors(origin,env)))h.set(k,v);
        return new Response(cached,{status:200,headers:h});
      }
      console.info("PERSONAL_STORAGE_KV_MISS",{route:requestUrl.pathname,cache:"persistent"});
    }catch(cacheError){console.warn("PERSONAL_STORAGE_KV_CACHE_READ_FAILED",String(cacheError?.message||cacheError));}
  }
  let response;
  try {
    response = await api(req,env);
  } catch(e) {
    console.error("PERSONAL_STORAGE_UNHANDLED_ERROR", {
      error_name: String(e?.name || "Error"),
      error_message: String(e?.message || "Internal server error").slice(0,1000),
      stack: String(e?.stack || "").slice(0,2000)
    });
    response = reply({error:"Internal server error"},500);
  }
  if(cacheEnabled&&response.ok){
    try{
      if(cacheKey){
        await env.CACHE.put(cacheKey,await response.clone().text(),{expirationTtl:PERSISTENT_CACHE_TTL});
        console.info("PERSONAL_STORAGE_KV_WRITE_SUCCESS",{route:requestUrl.pathname,ttl_seconds:PERSISTENT_CACHE_TTL});
      }else if(isCacheMutation(req,requestUrl)){
        await env.CACHE.put(revisionKey,crypto.randomUUID());
        console.info("PERSONAL_STORAGE_KV_INVALIDATED",{route:requestUrl.pathname,revision:"updated"});
      }
    }catch(cacheError){console.warn("PERSONAL_STORAGE_KV_CACHE_WRITE_FAILED",String(cacheError?.message||cacheError));}
  }
  const h=new Headers(response.headers); for(const [k,v] of Object.entries(cors(origin,env)))h.set(k,v);
  return new Response(response.body,{status:response.status,headers:h});
}};
