# AEGIS v4.11.7 Specialist Classifiers

الإضافة:
- إضافة Specialist Classifiers كطبقة تحليل منفصلة وواضحة.
- كل classifier يطلع:
  - score
  - severity
  - evidence
  - recommendation

الـ classifiers المضافة:
1. Permission Risk Classifier
2. Network Risk Classifier
3. Secrets Classifier
4. WebView Classifier
5. Dynamic Behavior Classifier
6. MITRE Classifier

أماكن الظهور:
- Analysis page: كارت جديد باسم Specialist Classifiers.
- Report JSON: specialist_classifiers.
- Artifact: ai/specialist_classifiers.json.
- HTML/PDF Report: section جديد باسم Specialist Classifiers.

الهدف:
- تقريب المشروع من Architecture التي تحتوي على Specialist Classifiers.
- جعل التحليل أكثر explainable و product-like.
