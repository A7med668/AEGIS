# AEGIS v4.9.1 Missing Report / Lineage Safe Fix

المشكلة:
- بعد رفع APK، الواجهة كانت تطلب report.json و ai/lineage.json قبل ما التحليل يخلص.
- لو الملفات لسه ما اتولدتش، backend كان بيرجع 500.
- ده كان ممكن يسبب شاشة فاضية أو توقف في الواجهة.

الإصلاح:
- /api/jobs/{job_id}/report يرجع pending response بدل 500 لو report.json لسه مش موجود.
- /api/jobs/{job_id}/lineage يرجع pending/default lineage بدل 500 لو lineage.json لسه مش موجود.
- أزرار HTML/PDF report في الواجهة تبقى disabled لحد ما التقرير يجهز.
- رسالة Risk Explanation تعرض إن التقرير لسه بيتولد.

بعد التحديث:
- اقفل backend وfrontend.
- شغل الاتنين من جديد.
- ارفع APK جديد.
