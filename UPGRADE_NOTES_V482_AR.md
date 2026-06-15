# AEGIS v4.8.2 Evaluation Dashboard Metrics

الإضافة دي بتخلي صفحة Evaluation تعرض metrics واضحة للتقييم العلمي:

- Total samples
- Benign samples
- Malware / suspicious samples
- Correct predictions
- False positives
- False negatives
- Accuracy
- Precision
- Recall
- F1-score
- Confusion Matrix
- Evaluation rows table

ملاحظة:
- في التقييم، Medium/High/Critical يتم اعتبارهم Predicted Risky.
- Informational/Low يتم اعتبارهم Predicted Benign.
- النتائج تعتمد على labels الموجودة من evaluation_dataset/benign و evaluation_dataset/malware.
