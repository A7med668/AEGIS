# AEGIS APK Studio v3.6 - Risk Explainability

النسخة دي لا تغيّر فكرة الـ detection الأساسية بقدر ما تنظّم تفسير النتيجة.

## الجديد

- فصل `risk_reasons` عن `informational_observations`.
- تجميع permissions المتشابهة في `risk_reason_groups`.
- تغيير الملخص من `from 25 reasons` إلى `Risk groups: X; observations: Y`.
- GUI يعرض Risk groups و Observations و Strong evidence بشكل واضح.
- الـ observations تشمل dynamic logs العادية و calibration notes؛ دي سياق وليست دليل malware مستقل.

## الهدف

لو تطبيق عادي عنده permissions كثيرة وruntime logs عادية، المستخدم يشوف إنه `medium` لأنه يحتاج مراجعة، مش لأنه malware مؤكد.
