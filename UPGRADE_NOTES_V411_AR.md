# AEGIS v4.11 Evaluation + Dynamic Upgrade

الإضافات الجديدة:
1. Dataset Manager UI
   - عرض كل عينات evaluation_dataset.
   - Upload benign APK.
   - Upload suspicious/malware APK.
   - Delete sample من الواجهة.

2. Run Evaluation from UI
   - زر Run Evaluation داخل صفحة Evaluation.
   - يشغل scripts/run_evaluation_dataset.py من backend background task.
   - يكتب النتائج في evaluation_dataset/results/evaluation_summary.json.
   - endpoint جديد:
     POST /api/evaluation/run
     GET /api/evaluation/run/status

3. Wrong Predictions Table
   - يعرض False Positives و False Negatives.
   - يوضح true label و predicted label و score.
   - يقترح suggested fix لكل خطأ.

4. Calibration Dashboard
   - يجرب thresholds من 50 إلى 90.
   - يعرض Accuracy / Precision / Recall / F1 / FP / FN.
   - يختار best threshold based on F1.

5. Dynamic Replay Polish
   - Runtime Timeline.
   - Network Runtime panel.
   - Video/screenshot/actions/AppOps/filesystem/cleanup panels محسنة.

Endpoints جديدة:
- GET /api/evaluation/dataset
- POST /api/evaluation/dataset/{label}
- DELETE /api/evaluation/dataset/{label}/{filename}
- POST /api/evaluation/run
- GET /api/evaluation/run/status
- GET /api/evaluation/wrong-predictions
- GET /api/evaluation/calibration
