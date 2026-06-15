# AEGIS v4.8.1 Local Demo Rate Limit Fix

المشكلة:
- أثناء التحليل الواجهة بتعمل polling كتير على status/jobs/events.
- ده كان بيعدي 120 request/minute وبيظهر Rate limit exceeded.

التعديل:
- في local demo أصبح RATE_LIMIT_ENABLED=false افتراضيًا.
- تم رفع الحد المحلي إلى 1000/min.
- endpoints الخاصة بالـ polling لا يتم احتسابها ضد الـ rate limit.
- production profile مازال يقدر يفعّل rate limiting من .env.production.example.

بعد التحديث:
- اقفل backend وشغله تاني.
- امسح job القديم أو ارفع APK جديد.
