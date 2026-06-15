# AEGIS APK Studio v3.4 - Context-Aware Risk Calibration

النسخة دي تقلل الـ false positives أكتر من v3.3.

## أهم التغييرات

- Permission bucket cap نزل من 25 إلى 18.
- Dynamic generic cap نزل من 10 إلى 8.
- إضافة app profile guess:
  - app_store_like
  - file_manager_like
  - camera_or_voice_like
  - background_sync_like
  - generic
- الصلاحيات المتوقعة حسب نوع التطبيق تقلل noise، لكنها لا تلغي strong evidence.
- تطبيقات permissions-heavy بدون strong evidence تتثبت غالبًا عند medium/55 بدل medium عالي أو high.
- High/Critical مازال يحتاج strong evidence مثل Accessibility+Overlay أو dynamic code loading أو suspicious domains أو high dynamic behavior.

## الهدف

تطبيقات عادية كثيرة الصلاحيات مثل app stores أو file managers لا تظهر كـ high risk لمجرد كثرة الصلاحيات.

## معنى Medium

Medium هنا يعني: يحتاج مراجعة أو تشغيل dynamic، وليس malware confirmed.
