# AEGIS APK Studio v4.1 Upgrade Notes

التعديلات المضافة في هذه النسخة:

## 1) Static Analysis أقوى بـ apktool / jadx

- تم إضافة تشغيل اختياري لـ `apktool` لفك AndroidManifest.xml والـ resources/smali.
- تم إضافة تشغيل اختياري لـ `jadx` لاستخراج Java/Kotlin source indicators.
- لو الأدوات غير موجودة، المشروع لا يتوقف؛ يعمل fallback باستخدام ZIP/aapt ويرسل warning واضح في التقرير.
- تم إضافة مؤشرات جديدة:
  - WebView / JavaScript bridge
  - Dynamic code loading
  - Cryptography usage
  - Root/tamper checks
  - Anti-analysis / emulator detection strings
- التقرير يعرض حالة كل أداة: `apktool`, `jadx`, `aapt`, `apksigner`.

## 2) تحسين التقرير وإضافة Limitations

تم إضافة قسم `limitations` داخل `report.json` وفي HTML/PDF report يوضح أن:

- التقرير أداة triage وليس حكم نهائي.
- ضعف الأدوات أو obfuscation قد يقلل دقة static analysis.
- dynamic analysis محدود بوقت التشغيل ومسارات الواجهة التي تم تفعيلها.
- AI findings تحتاج مراجعة analyst حتى لو كانت evidence-grounded.

## 3) تأمين Dynamic Analysis

- default الآن: `DYNAMIC_REQUIRE_EMULATOR=true`.
- أي device حقيقي متصل بـ ADB يتم رفضه افتراضيًا.
- default الآن: `DYNAMIC_UNINSTALL_AFTER_ANALYSIS=true`.
- تم إضافة `DYNAMIC_FORCE_STOP_AFTER_ANALYSIS=true`.
- التقرير يحفظ `safety_policy` و `cleanup` لتوضيح هل تم التحقق من emulator وهل تم uninstall/force-stop.

## 4) Evaluation Dataset

تم إضافة فولدر:

```text
evaluation_dataset/
  benign/
  malware/
  results/
```

وتشغيله يكون كده:

```bash
python scripts/run_evaluation_dataset.py --dataset evaluation_dataset --storage storage/evaluation_runs --out evaluation_dataset/results/evaluation_summary.json
```

السكريبت يحلل كل APK، يضيف label حسب الفولدر، ثم يطلع precision/recall/false-positive metrics.

## 5) UI + Progress

- تم إضافة Pipeline step tracker في صفحة Analysis.
- تم عرض حالة أدوات static analysis داخل الواجهة.
- تم عرض dynamic safety/cleanup status.
- تم إضافة Limitations card.
- تم إضافة تعليمات سريعة لتشغيل evaluation dataset من صفحة Evaluation.

## 6) UI Pro + README Compliance

- تم إضافة تبويب جديد باسم **README Check** داخل الواجهة.
- التبويب يعرض checklist لكل التعديلات المذكورة في README:
  - apktool static integration
  - jadx source integration
  - report limitations
  - dynamic emulator safety
  - evaluation dataset workflow
  - professional UI progress
  - safe artifact download
- تم إضافة endpoint جديد:

```text
GET /api/readiness
```

يرجع حالة تنفيذ البنود، ويعرض runtime warnings لو أدوات اختيارية مثل `apktool` أو `jadx` غير موجودة في PATH بدون ما يوقف المشروع.
