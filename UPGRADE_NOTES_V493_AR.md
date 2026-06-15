# AEGIS v4.9.3 Global Boot Guard

المشكلة:
- الشاشة بتظهر بخلفية فقط بدون UI.
- ده معناه إن CSS اتحمل لكن React حصل له crash بدري أو أثناء boot/mount.

الإصلاح:
- إضافة global boot guard في main.jsx.
- التقاط window error و unhandled promise rejection.
- لو React فشل قبل App، يظهر error واضح بدل الشاشة الفاضية.
- تحسين loadJob بحيث أي endpoint يفشل يرجع fallback بدل ما يكسر الواجهة.
- حماية حالة pending report/lineage/artifacts بعد رفع APK.

بعد التحديث:
- اقفل backend وfrontend.
- شغل frontend من جديد.
- اعمل Ctrl+F5.
- لو ظهر AEGIS frontend boot error، ابعتلي الرسالة الظاهرة.
