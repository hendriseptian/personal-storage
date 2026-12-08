# Optimasi D1 dan cache Personal Storage

Perubahan source:
- Worker 1.15.0 menambahkan cache respons GET di Cloudflare KV untuk /api/folders, /api/stats, /api/files, /api/reports, /api/share-links, dan /api/telegram-import/inbox.
- Cache dipisahkan berdasarkan tanggal kalender Asia/Jakarta dan revision key berubah setelah operasi tulis API berhasil.
- Frontend menyimpan metadata JSON terpilih di localStorage dengan batas total sekitar 2.4 MB dan maksimum 40 entri. Cache berakhir saat tanggal Jakarta berganti; operasi tulis dan tombol refresh menghapus cache lokal.
- Tidak ada isi file, foto, atau video yang dimasukkan ke cache browser/KV.

## Aktifkan Cloudflare KV

Cache Worker aktif setelah binding KV tersedia. Tanpa binding ini, Worker tetap berjalan normal dan browser cache tetap berfungsi.

1. Buka Cloudflare Dashboard → Workers & Pages → KV.
2. Buat namespace, misalnya `PERSONAL_STORAGE_CACHE`.
3. Buka Worker API Personal Storage (`personal-vault-api`) → Settings → Bindings.
4. Tambahkan binding bertipe KV Namespace:
   - Variable name: `PS_CACHE`
   - KV namespace: `PERSONAL_STORAGE_CACHE`
5. Save dan deploy Worker versi terbaru.

Jangan membuat binding dengan nama lain kecuali kode Worker juga disesuaikan.

## Terapkan index D1

Jalankan isi file `migrations/005_read_optimization_indexes.sql` pada database D1 `personal-vault-db` melalui Cloudflare Dashboard → D1 → Console, atau jalankan migration melalui Wrangler. Index ini aman dijalankan ulang dan tidak mengubah data.

## Perilaku cache

- KV Worker: cache respons sampai pergantian tanggal Asia/Jakarta; revision berubah setelah operasi tulis berhasil sehingga request berikutnya membangun cache baru.
- Browser: metadata respons disimpan lokal, dibatasi ukuran dan jumlah entri, serta berakhir saat tanggal Jakarta berganti. Tombol refresh dan operasi tulis membersihkan cache lokal.
- Cache hanya untuk metadata API. Endpoint upload, move, rename, delete, preview, dan download tidak di-cache.
- D1 tetap menjadi sumber data utama.
