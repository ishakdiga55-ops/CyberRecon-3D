# Cyber-Recon-3D-Graph 🕷️

أداة استطلاع أمني (OSINT / Recon) وتصور البيانات في رسم بياني ثلاثي الأبعاد باستخدام React + Three.js + Python، مع دمج تحليل الذكاء الاصطناعي المحلي (Ollama).

> ⚠️ **تنبيه قانوني وأخلاقي:** هذه الأداة مخصصة فقط لفحص النطاقات التي تملكها، أو بيئات التدريب المصرح بها مثل `scanme.nmap.org`، أو وضع العرض التجريبي `--demo`. الاختراق أو الفحص بدون إذن كتابي جريمة.

## ✨ المميزات
- جمع معلومات DNS، ترويسات الأمان (Security Headers)، التقنيات، والروابط الداخلية/الخارجية.
- بناء رسم بياني (Nodes + Links) وتصنيفه بالألوان حسب النوع.
- تصور ثلاثي الأبعاد تفاعلي متوهج (Force Graph 3D) يشبه أدوات التحليل الاحترافية.
- لوحة طرفية جانبية تعرض السجلات وتقرير الذكاء الاصطناعي.
- وضع Demo كامل يعمل مباشرة بدون فحص شبكي.
- سكربت أتمتة GitHub Actions (pip-audit + npm audit + CodeQL).

## 🗂️ هيكل المشروع
- `backend/` : سكربت الزحف والتحليل وتوليد `graph.json`.
- `frontend/` : واجهة React + Vite + Three.js.
- `.github/workflows/security.yml` : فحص أمني آلي.
- `SECURITY.md` : سياسة الإفصاح المسؤول والاستخدام القانوني.

## 🚀 التشغيل السريع

### 1) تشغيل الواجهة مباشرة (بيانات Demo جاهزة)
```bash
cd frontend
npm install
npm run dev
```
افتح الرابط الظاهر (عادة `http://localhost:5173`).

### 2) تشغيل الـ Backend لتوليد بيانات حقيقية
```bash
cd backend
python -m venv venv
# Windows: venv\Scripts\activate
# Linux/Mac: source venv/bin/activate
pip install -r requirements.txt

# فحص نطاق تملكه أنت (مثال: صفحتك على GitHub Pages)
python recon.py --target "https://ishakdiga55-ops.github.io/Product-Showcase/" --out "../frontend/public/graph.json"

# أو وضع Demo سريع بدون شبكة
python recon.py --demo --out "../frontend/public/graph.json"
```

### 3) تفعيل تحليل AI محلي (اختياري)
شغل [Ollama](https://ollama.com/) ثم:
```bash
ollama pull qwen2.5-coder:7b
python recon.py --target "https://ishakdiga55-ops.github.io/Product-Showcase/" --ollama --out "../frontend/public/graph.json"
```

## 🎥 صناعة فيديو مثل الصورة
1. شغل الواجهة بملء الشاشة (F11) ووضع Dark.
2. استخدم OBS Studio أو Playwright لتسجيل دوران الرسم البياني + لوحة الطرفية.
3. أضف موسيقى هادئة وتأثير كتابة (Typing) في المونتاج.

## 🛡️ الترخيص
MIT License — مع الالتزام الصارم بسياسة الاستخدام القانوني في `SECURITY.md`.