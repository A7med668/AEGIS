# AEGIS APK Studio v3.5 - Benign Runtime Risk Calibration

هذه النسخة تقلل الـ false positives أكثر بعد تشغيل الـ Dynamic Analysis.

## ما الجديد؟

- Generic runtime indicators مثل network logs و TLS logs و socket table أصبحت معلومات triage وليست دليل خطر قوي.
- Dynamic generic score cap أصبح 3 فقط.
- Permission score cap أصبح 16.
- Dynamic code loading وحده لا يرفع التطبيق إلى High إلا لو مرتبط بسلوك network/suspicious واضح.
- Permission-heavy + generic runtime apps يتم وضعها في نطاق medium/low بدل high.
- High/Critical ما زال يحتاج hard strong evidence مثل Accessibility+Overlay أو SMS+Boot+Network أو known bad/C2 indicators.

## النتيجة المتوقعة

تطبيقات عادية كثيرة الصلاحيات قد تظهر كـ medium للمراجعة، لكنها لن تظهر high أو critical بدون دليل قوي.

## ملاحظات

Medium يعني: يحتاج مراجعة وليس malware confirmed.
