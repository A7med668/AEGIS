# AEGIS v4.11.3 Async Dynamic Start

الإصلاح:
- زر Start Dynamic لم يعد ينتظر انتهاء dynamic analysis.
- endpoint /api/jobs/{job_id}/dynamic يرجع بسرعة عندما sync=false.
- لو QUEUE_ENABLED=true يستخدم job_queue.
- لو QUEUE_ENABLED=false يستخدم FastAPI background task بدل synchronous blocking.
- كل وظائف dynamic كما هي: install, launch, video, screenshots, logs, network, AppOps, filesystem diff, cleanup, snapshot reset.
- frontend dynamic API بقى يدعم duration_seconds اختياريًا ويرسل sync=false افتراضيًا.

النتيجة:
- رسالة Processing request تظهر ثواني قليلة فقط.
- التحليل يكمل في الخلفية.
- UI يتابع الحالة من events/job status.
