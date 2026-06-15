# AEGIS v4.10 Agentic Response Engine

الإضافة الجديدة:
- Agentic Response Engine يشتغل بعد توليد التقرير.
- لو التطبيق High/Critical أو risk score أعلى من threshold، يعمل response actions.
- الوضع الافتراضي Safe Dry Run، يعني لا يرسل إيميل حقيقي ولا ينفذ external action إلا لو فعلت الإعدادات.

Actions المدعومة:
- Local incident record: agentic/incident.json
- Local quarantine copy: agentic/quarantine/<apk>
- Email alert عبر SMTP
- Webhook alert لأي SIEM/SOAR endpoint
- UI section جديد باسم Agentic Response
- API endpoints:
  - GET /api/jobs/{job_id}/agentic
  - POST /api/jobs/{job_id}/agentic/run
  - GET /api/agentic/policy

إعدادات مهمة:
AGENTIC_ENABLED=true
AGENTIC_DRY_RUN=true
AGENTIC_RISK_SCORE_THRESHOLD=75
AGENTIC_EMAIL_ENABLED=false
AGENTIC_EMAIL_TO=
SMTP_HOST=
SMTP_FROM=

لتفعيل إرسال إيميل حقيقي:
- AGENTIC_EMAIL_ENABLED=true
- AGENTIC_DRY_RUN=false
- املأ SMTP_HOST / SMTP_USERNAME / SMTP_PASSWORD / SMTP_FROM / AGENTIC_EMAIL_TO

Safety:
- الافتراضي Dry Run.
- لا يوجد حذف تلقائي.
- أي action يتم تسجيله في agentic/response.json و agentic/actions.jsonl.
