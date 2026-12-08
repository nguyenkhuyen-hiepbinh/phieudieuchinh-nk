// Máy chủ AI đọc phiếu điều chỉnh điểm – Trường THCS-THPT Nguyễn Khuyến
// Chạy trên Render (Node 18+), không cần thư viện ngoài.
// Biến môi trường (đặt trong Render › Environment):
//   GEMINI_API_KEY  (bắt buộc, bí mật)   khoá API Gemini
//   APP_PASSWORD    (bắt buộc, bí mật)   mật khẩu người dùng nhập trên trang
//   GEMINI_MODEL    (tuỳ chọn)           mặc định gemini-3.1-flash-lite
//   TEST_MODE       "1" = đang thử với gói Free, trang hiện cảnh báo chỉ dùng phiếu giả
//   ALLOWED_ORIGIN  địa chỉ trang web được gọi máy chủ (phân cách bằng dấu phẩy)
// Máy chủ KHÔNG lưu ảnh, không ghi nội dung phiếu vào nhật ký.
'use strict';
const http = require('http');
const crypto = require('crypto');

const PORT = process.env.PORT || 10000;
const KEY = process.env.GEMINI_API_KEY || '';
const PASS = process.env.APP_PASSWORD || '';
const MODEL = (process.env.GEMINI_MODEL || 'gemini-3.1-flash-lite').trim();
const TEST = process.env.TEST_MODE === '1';
const BASE = (process.env.GEMINI_BASE || 'https://generativelanguage.googleapis.com').replace(/\/$/, '');
const ORIGINS = (process.env.ALLOWED_ORIGIN || 'https://phieudieuchinh-nk.onrender.com').split(',').map(s => s.trim()).filter(Boolean);
const MAX_BODY = 9 * 1024 * 1024;          // ~9 MB (ảnh base64)
const PER_MIN = +(process.env.RATE_PER_MIN || 20);

const PROMPT = `Bạn là nhân viên Phòng Học vụ đang chép lại một PHIẾU ĐIỀU CHỈNH ĐIỂM BÀI KIỂM TRA viết tay (Trường THCS-THPT Nguyễn Khuyến) từ ảnh scan.
Phiếu có 2 mặt:
- MẶT TRƯỚC: dòng đầu "Môn ... Lớp ... Học kì ... Năm học 20..-20.. Giáo viên bộ môn ..."; dòng "Bài kiểm tra: □ Thường xuyên / □ Giữa kì / □ Cuối kì" (ô được đánh dấu là loại bài), "Ngày kiểm tra", "Ngày trả bài", "Tờ số .../...". Bảng 10 dòng, các cột: STT | Họ và tên học sinh | HS ký đề nghị | Câu/ý đề nghị | TH (A/B) | Điểm cũ | Điểm sau điều chỉnh | GV chấm lần 1 | GV chấm lần 2 | Ghi chú.
- MẶT SAU: "Ý kiến của tổ trưởng chuyên môn" (các dòng viết tay), khung PHÒNG HỌC VỤ (Nhận: ngày, Cập nhật: ngày, ô "Tổ trưởng ký số"), chữ ký TỔ TRƯỞNG CHUYÊN MÔN, chữ ký DUYỆT PHÓ HIỆU TRƯỞNG.
QUY TẮC: Chép ĐÚNG những gì viết, không suy đoán, không tự tính, không sửa điểm. Ô trống để "". Điểm giữ nguyên cách viết (ví dụ "6,75"). Ô chữ ký: nếu có chữ ký hoặc tên viết tay thì ghi tên đọc được, đọc không ra tên thì ghi "có ký", không có gì thì "". Chỉ liệt kê các dòng có nội dung. Nếu một ô đọc không chắc chắn, vẫn ghi giá trị đọc được nhiều khả năng nhất và đưa tên trường đó vào mảng "nghi_ngo" của dòng (hoặc "nghi_ngo_chung" với thông tin đầu phiếu). Năm học ghi dạng "2026-2027". Học kì ghi "1" hoặc "2". Ngày ghi dd/mm/yyyy.
Trả về DUY NHẤT một đối tượng JSON, không giải thích, theo mẫu:
{"loai_trang":"mat_truoc|mat_sau|khac","mon":"","lop":"","hoc_ki":"","nam_hoc":"","giao_vien":"","loai_bai":"Thường xuyên|Giữa kì|Cuối kì|","ngay_kiem_tra":"","ngay_tra_bai":"","to_so":"",
"dong":[{"stt":1,"ho_ten":"","hs_ky":true,"cau_y":"","th":"A|B|","diem_cu":"","diem_sau":"","gv_cham_1":"","gv_cham_2":"","ghi_chu":"","nghi_ngo":["ho_ten"]}],
"nghi_ngo_chung":["lop"],"y_kien_to_truong":"","to_truong_ky":false,"ten_to_truong":"","hoc_vu_nhan":"","hoc_vu_cap_nhat":"","ky_so":false,"pht_duyet":false,"ghi_chu_doc":"điều bất thường nếu có, ngắn gọn"}
Tên trường dùng trong nghi_ngo: ho_ten, hs_ky, cau_y, th, diem_cu, diem_sau, gv_cham_1, gv_cham_2, ghi_chu, mon, lop, hoc_ki, nam_hoc, giao_vien, loai_bai, ngay_kiem_tra, ngay_tra_bai, to_so.`;

// ---- giới hạn lượt theo địa chỉ IP ----
const hits = new Map();
function limited(ip) {
  const now = Date.now(), arr = (hits.get(ip) || []).filter(t => now - t < 60000);
  arr.push(now); hits.set(ip, arr);
  if (hits.size > 5000) hits.clear();
  return arr.length > PER_MIN;
}
// ---- chống dò mật khẩu: khoá IP 10 phút sau 8 lần sai ----
const fails = new Map();
function locked(ip) { const f = fails.get(ip); return f && f.n >= 8 && Date.now() - f.t < 600000; }
function failed(ip) { const f = fails.get(ip) || { n: 0, t: 0 }; if (Date.now() - f.t > 600000) f.n = 0; f.n++; f.t = Date.now(); fails.set(ip, f); }
function passOk(p) {
  if (!PASS) return false;
  const a = crypto.createHash('sha256').update(String(p || '')).digest();
  const b = crypto.createHash('sha256').update(PASS).digest();
  return crypto.timingSafeEqual(a, b);
}

function cors(req, res) {
  const o = req.headers.origin || '';
  if (ORIGINS.includes('*') || ORIGINS.includes(o)) {
    res.setHeader('Access-Control-Allow-Origin', ORIGINS.includes('*') ? '*' : o);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type,X-App-Password');
    res.setHeader('Access-Control-Max-Age', '600');
  }
}
function send(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(Object.assign(new Error('Ảnh quá lớn'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function askGemini(b64, mime) {
  const url = `${BASE}/v1beta/models/${encodeURIComponent(MODEL)}:generateContent`;
  const body = {
    contents: [{ role: 'user', parts: [{ text: PROMPT }, { inline_data: { mime_type: mime, data: b64 } }] }],
    generationConfig: { temperature: 0, responseMimeType: 'application/json' }
  };
  const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 120000);
  let r;
  try { r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': KEY }, body: JSON.stringify(body), signal: ctl.signal }); }
  catch (e) { throw Object.assign(new Error(e.name === 'AbortError' ? 'Gemini trả lời quá lâu' : 'Không kết nối được Gemini'), { status: 502, code: 'upstream_error' }); }
  finally { clearTimeout(timer); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    const m = (j.error && j.error.message) || ('HTTP ' + r.status);
    const code = r.status === 429 ? 'rate_limited' : (r.status === 400 && /api key/i.test(m)) || r.status === 403 ? 'bad_key' : r.status === 404 ? 'bad_model' : 'upstream_error';
    throw Object.assign(new Error(m.slice(0, 300)), { status: r.status === 429 ? 429 : 502, code });
  }
  const cand = (j.candidates || [])[0];
  const text = cand && cand.content && (cand.content.parts || []).map(p => p.text || '').join('').trim();
  if (!text) throw Object.assign(new Error('Gemini không trả về nội dung' + (cand && cand.finishReason ? ' (' + cand.finishReason + ')' : '')), { status: 502, code: 'empty' });
  return { text, usage: j.usageMetadata || null };
}

const server = http.createServer(async (req, res) => {
  cors(req, res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const path = (req.url || '').split('?')[0];
  try {
    if (req.method === 'GET' && (path === '/' || path === '/api/health')) {
      return send(res, 200, { ok: true, app: 'phieu-dieu-chinh-ai', model: MODEL, test: TEST, ready: !!(KEY && PASS), missing: [!KEY && 'GEMINI_API_KEY', !PASS && 'APP_PASSWORD'].filter(Boolean) });
    }
    if (req.method === 'POST' && path === '/api/check') {
      if (locked(ip)) return send(res, 429, { error: 'Sai mật khẩu nhiều lần, thử lại sau 10 phút', code: 'locked' });
      if (!passOk(req.headers['x-app-password'])) { failed(ip); return send(res, 401, { error: 'Sai mật khẩu', code: 'bad_password' }); }
      return send(res, 200, { ok: true, model: MODEL, test: TEST, ready: !!KEY });
    }
    if (req.method === 'POST' && path === '/api/read') {
      if (locked(ip)) return send(res, 429, { error: 'Sai mật khẩu nhiều lần, thử lại sau 10 phút', code: 'locked' });
      if (!passOk(req.headers['x-app-password'])) { failed(ip); return send(res, 401, { error: 'Sai mật khẩu', code: 'bad_password' }); }
      if (!KEY) return send(res, 503, { error: 'Máy chủ chưa có khoá GEMINI_API_KEY', code: 'no_key' });
      if (limited(ip)) return send(res, 429, { error: 'Gửi quá nhiều trang trong 1 phút, chờ một chút', code: 'rate_limited' });
      let j; try { j = JSON.parse(await readBody(req)); } catch (e) { return send(res, e.status || 400, { error: e.status ? e.message : 'Dữ liệu gửi lên không hợp lệ', code: 'bad_request' }); }
      const m = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(String(j && j.image || ''));
      if (!m) return send(res, 400, { error: 'Thiếu ảnh hoặc sai định dạng (JPEG/PNG/WebP)', code: 'bad_request' });
      const t0 = Date.now();
      const out = await askGemini(m[2], m[1]);
      console.log(`read ok ${Date.now() - t0}ms tokens=${out.usage ? out.usage.totalTokenCount : '?'}`); // không ghi nội dung phiếu
      return send(res, 200, { text: out.text, model: MODEL, test: TEST, usage: out.usage });
    }
    send(res, 404, { error: 'Không có' });
  } catch (e) {
    console.log('error', e.code || '', String(e.message).slice(0, 200));
    send(res, e.status || 500, { error: e.message || 'Lỗi máy chủ', code: e.code || 'server_error' });
  }
});
server.listen(PORT, () => console.log(`AI server on ${PORT}, model ${MODEL}, test=${TEST}, ready=${!!(KEY && PASS)}`));
