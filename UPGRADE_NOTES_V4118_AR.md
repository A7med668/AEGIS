# AEGIS v4.11.8 PostgreSQL Operational DB

الإضافة:
- إضافة PostgreSQL Operational DB mirror بجانب JSON storage.
- JSON ما زال fallback وآمن للديمو.
- عند تفعيل PostgreSQL يتم sync للبيانات في tables واضحة.

Tables:
- jobs
- artifacts
- events
- static_findings
- dynamic_findings
- risk_scores
- ai_findings
- reviews
- evaluation_runs
- agentic_actions

Endpoints:
- GET  /api/db/status
- POST /api/db/schema
- POST /api/db/sync/{job_id}
- POST /api/db/sync-all

تشغيل PostgreSQL محليًا:
docker compose -f docker-compose.postgres.yml up -d

إعدادات .env:
OPERATIONAL_DB_ENABLED=true
DATABASE_URL=postgresql://aegis:aegis_password@127.0.0.1:5432/aegis
OPERATIONAL_DB_AUTOINIT=true

بعد تفعيل DB:
cd backend
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

Sync يدوي:
python scripts/sync_postgres_operational_db.py --init-schema
