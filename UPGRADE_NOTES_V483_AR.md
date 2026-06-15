# AEGIS v4.8.3 Evaluation Threshold Calibration

التحسين:
- Medium لم يعد يُحسب تلقائيًا كـ malware/risky prediction.
- Medium الآن يعني Review Needed.
- في الـ Evaluation، التطبيق يعتبر Predicted Risky فقط إذا:
  - High أو Critical
  - أو score >= 75

الهدف:
- تقليل False Positives للتطبيقات السليمة كثيرة الصلاحيات مثل:
  - Browser
  - File manager
  - Media player

الميزة:
- حتى لو evaluation_summary.json اتولد من نسخة قديمة، الـ API يعيد حساب metrics بالقاعدة الجديدة عند العرض في الواجهة.
