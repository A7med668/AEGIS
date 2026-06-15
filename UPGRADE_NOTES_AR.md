# ملاحظات النسخة المحسنة 3.1

دي نسخة محسنة من AEGIS APK Studio فيها أهم التعديلات اللي ظهرت من التجربة العملية.

## أهم التعديلات

1. إصلاح مشكلة `Internal Server Error` عند رفع APK والـ GUI يطلب `report.json` قبل ما يتولد.
2. تشديد Prompt الخاص بـ Llama3/Mistral عشان يمنع الهلوسة.
3. إضافة Evidence Validator: أي finding من الموديل بدون `evidence_refs` حقيقية يتم حذفه قبل التقرير النهائي.
4. منع Findings عامة زي XSS/CSRF/SQL Injection إلا لو فيه WebView/JavaScript evidence واضح.
5. إضافة MITRE Mobile mapping للـ findings المؤكدة.
6. تحسين static analysis باستخراج:
   - WebView indicators
   - Dynamic code loading indicators
   - Secrets
   - Network indicators
7. تحسين dynamic analysis وحفظ artifacts إضافية:
   - `install_output.txt`
   - `logcat.txt`
   - `dumpsys_package.txt`
   - `dumpsys_activity_top.txt`
   - `ps.txt`
   - `proc_net_tcp.txt`
   - `screenshot_001.png`
8. إضافة Artifact panel في الـ GUI.
9. إضافة Delete Job من الـ GUI.
10. Dynamic Analysis يعمل AI Recompute تلقائيًا بعد ما يخلص، لو `DYNAMIC_AUTO_RECOMPUTE=true`.

## التشغيل المختصر

### Terminal 1

```bash
ollama serve
```

### Terminal 2

```bash
cd ~/OneDrive/Desktop/aegis-apk-studio-product/backend
source .venv/Scripts/activate
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level debug
```

### Terminal 3

```bash
cd ~/OneDrive/Desktop/aegis-apk-studio-product/frontend
npm run dev
```

افتح:

```text
http://127.0.0.1:5173
```

## ترتيب التحليل من الـ GUI

```text
Upload APK
→ Static + AI يخلص
→ Analysis
→ Start Dynamic
→ Refresh
→ Local AI
→ Lineage
→ Review
```

## مكان النتائج

```text
storage/jobs/<job_id>/
```

أهم الملفات:

```text
report.json
static/static_result.json
dynamic/dynamic_report.json
ai/ai_final_assessment.json
ai/model_runs.jsonl
ai/lineage.json
```
