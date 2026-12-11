# Insta Auto DM

داشبورد عربي RTL لأتمتة الرد الخاص على تعليقات Instagram عبر Meta / Instagram API الرسمي. عندما يكتب متابع كلمة مفتاحية مثل `PROMPT01` أو `CODE01`، ترسل الأداة له **رداً خاصاً واحداً** بالنص والرابط المحددين في الداشبورد.

## المزايا
- إنشاء حساب مدير وتسجيل دخول آمن للداشبورد.
- إدخال Instagram App ID / Secret وVerify Token من الداشبورد، مع تشفير الأسرار والتوكنات AES-256-GCM قبل الحفظ.
- ربط Instagram عبر Business Login for Instagram OAuth.
- اشتراك تلقائي في Webhooks التعليقات والرسائل بعد الربط.
- إدارة قواعد الكلمات: إضافة، تعديل، حذف، تفعيل/إيقاف، نص DM، رابط GitHub، وتقييد اختياري بمنشور.
- Webhook verification وفحص توقيع `X-Hub-Signature-256`.
- منع التكرار لنفس التعليق، ولنفس المستخدم مع نفس القاعدة بعد إرسال ناجح.
- سجل تعليقات ورسائل وحالات نجاح/فشل.
- صفحة محاكاة آمنة لا ترسل رسائل حقيقية.
- تجديد التوكن طويل الأجل وفصل الحساب من الداشبورد.

## التشغيل محلياً
المتطلبات: Node.js 20 أو أحدث. لا توجد حزم خارجية.

```bash
cp .env.example .env
npm start
```

افتح `http://localhost:3000`، أنشئ حساب المدير، ثم اذهب إلى **الربط والإعدادات** واتبع الخطوات المرقمة داخل الصفحة.

لتشغيل الاختبارات:

```bash
npm test
```

## إعداد Meta باختصار
1. أنشئ Meta App من نوع Business وأضف منتج Instagram.
2. اختر **API setup with Instagram login**.
3. انسخ **Instagram App ID** و**Instagram App Secret** إلى صفحة الإعدادات.
4. أضف Redirect URI المعروض في الداشبورد حرفياً.
5. اطلب: `instagram_business_basic`، `instagram_business_manage_comments`، `instagram_business_manage_messages`.
6. في Webhooks اختر Instagram، وضع Callback URL وVerify Token المعروضين/المحفوظين في الداشبورد.
7. اشترك في `comments` و`messages`.
8. اضغط **ربط Instagram عبر Meta** من الداشبورد ووافق بحسابك الاحترافي.

## النشر
- انشر على خادم HTTPS عام حتى تستطيع Meta الوصول إلى `/webhook` و`/instagram/callback`.
- اضبط `APP_BASE_URL` على رابط الإنتاج، و`APP_ENCRYPTION_KEY` على مفتاح ثابت من 32 بايت بصيغة base64 أو hex في متغيرات بيئة الخادم.
- اجعل مجلد `data/` دائماً ومحمياً؛ يحتوي قاعدة البيانات المحلية والأسرار المشفرة.
- اجعل Meta App في وضع Live، وأكمل App Review / Advanced Access والتحقق التجاري إذا طلبته Meta.
- فعّل «Allow access to messages» في إعدادات حساب Instagram الاحترافي.

## قواعد مهمة من Meta
- الرد الخاص رسالة واحدة لكل تعليق، ويجب إرساله خلال 7 أيام لتعليقات المنشورات والريلز.
- لا يمكن بدء محادثة باردة مع شخص لم يتفاعل أولاً.
- تعليق صاحب الحساب على منشوره قد لا يطلق Webhook؛ اختبر من حساب آخر.
- المحاكاة داخل الداشبورد لا ترسل شيئاً حقيقياً.

## الأمان وتدوير الأسرار
كان في النسخة القديمة من المستودع ملف `.env` منشور. حذف الملف من أحدث نسخة لا يمحو تاريخ Git؛ لذلك يجب اعتبار أي سر كان داخله مكشوفاً وتدويره/إلغاؤه من مصدره. لا ترفع `.env` أو مجلد `data/` إلى GitHub.

---

## English summary
Arabic RTL dashboard for Instagram comment-keyword private replies using Meta's official Instagram Login, Webhooks, and Messaging APIs. Run with Node.js 20+: copy `.env.example` to `.env`, run `npm start`, create the admin account, then follow the numbered setup steps in the dashboard. Never commit `.env` or `data/`.
