# AEGIS v4.9.5 Recommended Actions Scope Fix

المشكلة:
- بعد رفع APK، الواجهة كانت تعرض:
  ReferenceError: recommendedActions is not defined

السبب:
- صفحة Analysis كانت تستخدم recommendedActions في render.
- في بعض النسخ المحلية، المتغير لم يكن داخل scope الصحيح أو لم يتم تحديث ملف App.jsx فعليًا في frontend.

الإصلاح:
- تثبيت تعريف المتغيرات داخل App component قبل أي JSX render:
  - mitreMapping
  - recommendedActions
  - networkAnalysis
- التأكد من أن Recommended Actions و MITRE و Network Analysis لا تكسر الواجهة في pending state.

خطوات مهمة بعد التحديث:
1. اقفل frontend تمامًا Ctrl+C.
2. اقفل backend.
3. انسخ ملفات النسخة الجديدة فوق المشروع.
4. شغل frontend من جديد من فولدر frontend:
   npm install
   npm run dev
5. افتح المتصفح واعمل Ctrl+F5.
