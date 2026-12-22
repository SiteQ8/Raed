<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="Raed">
  </picture>
</p>
<!-- /logo -->

# رائد | Raed

<div dir="rtl">

سجل عربي للثغرات الأمنية المعلنة، يقرأ كل ما ينشره برنامج CVE خلال ساعة من نشره ثم يكتب خلاصته بالعربية، ومعها درجة الخطورة واحتمال الاستغلال وإدراج الثغرة في قائمة الثغرات المستغلة فعليا، ويبقى الوصف الأصلي كما نشرته جهة الترقيم لأنه المرجع.

<a href="https://cve.3li.info"><img src="docs/about/shot-ar.webp" width="100%" alt="الصفحة الرئيسية في رائد، وفيها البحث برقم الثغرة أو اسم المنتج"></a>

الموقع: [cve.3li.info](https://cve.3li.info)

## ما فيه

- **أحدث الثغرات**: آخر ثلاثين يوما يوما بيوم، مع بحث بالمنتج أو المورد أو الرقم وتصفية بالخطورة والاستغلال الفعلي.
- **صفحة السجل**: أي رقم منذ عام 1999، يقرأ مباشرة من خدمة CVE الرسمية ويعرض بالعربية مع شرح متجه CVSS واحتمال EPSS وتقدير SSVC.
- **الثغرات المستغلة فعليا**: قائمة CISA كاملة بالعربية.
- **النشرة الأسبوعية**: تصدر كل أحد وتبقى في عنوانها الدائم.
- **جهات الترقيم**: دليل بالعربية، والطريق إلى جهة ترقيم عربية مع نماذج جاهزة في [cna-kit](cna-kit).
- **نشرات رائد**: سجلات بصيغة CVE JSON 5 بوصف عربي إلى جانب الإنجليزي، في [advisories](advisories).
- **البيانات**: ملفات JSON التي يقرأ منها الموقع، وموجز Atom للثغرات الحرجة والمستغلة.

والأوقات كلها بتوقيت الكويت، أي UTC+3.

## كيف تكتب العربية

ليست الخلاصة ترجمة آلية، بل يكتبها المحرك في <code dir="ltr">docs/assets/engine/</code> من حقول السجل، أي من نوع الضعف في تصنيف CWE ومتجه CVSS واسم المنتج والمورد، وبعبارات روجعت من قبل، ثم تفحص الاختبارات كل صفحة قبل نشرها.

## التحديث

| المهمة | الموعد |
|---|---|
| سجل التغييرات في قائمة CVE وقائمة CISA | كل ساعة عند الدقيقة 17 |
| احتمالات EPSS لسجلات آخر ثلاثين يوما | مرة في اليوم |
| قائمة جهات الترقيم | مع كل تحديث |
| النشرة الأسبوعية | كل أحد للأسبوع المنتهي |

</div>

```sh
npm run update   # يجلب ما تغير منذ آخر تشغيل
npm run weekly   # يكتب نشرة كل أسبوع مكتمل
npm run build    # يبني الصفحات من القوالب
npm test         # يفحص العربية والأسماء وسلامة البيانات
```

<div dir="rtl">

## المصادر

السجلات من [قائمة CVE](https://github.com/CVEProject/cvelistV5) وفق [شروط استخدام البرنامج](https://www.cve.org/Legal/TermsOfUse)، والثغرات المستغلة من [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)، واحتمالات الاستغلال من [FIRST EPSS](https://www.first.org/epss/)، والتفاصيل في [NOTICE](NOTICE).

رائد عمل مستقل لا يتبع برنامج CVE، وCVE®&lrm; علامة تجارية مسجلة لمؤسسة MITRE.

</div>

## In English

Raed is an Arabic edition of the CVE List. Every record the CVE Program publishes is read within the hour and summarised in Arabic from its own fields: the weakness type, the CVSS vector, the product and the vendor. The summary is not a machine translation, and the original description stays beside it unchanged, with the CVSS score, the EPSS probability, the SSVC decision points and the CISA known exploited status.

The site also holds a weekly digest, the list of numbering authorities in Arabic, a CVSS 3.1 calculator, a watch list that stays in the browser and an application kit for a first Arab numbering authority. The data is plain JSON.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Raed is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Raed is refreshed every hour and closes a digest every Sunday, so the book takes its counts and examples from there, each with its date. It adds:

- Fresh examples of what to fix first, weighing severity against likely and proven exploitation (chapter 8, Network and Cloud Security, Residency and Sovereignty)
- The weakness types that recur most each week, with how many records carry them (chapter 9, Application Security and Open Banking)
- The flaws attackers are known to exploit, with the date each one had to be fixed (chapter 19, Security Operations, Threat Intelligence and Incident Response)

The [About page](https://cve.3li.info/about/en/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

رائد سجل عربي للثغرات الأمنية المعلنة، يقرأ كل ما ينشره برنامج CVE خلال ساعة ويكتب خلاصته بالعربية لمن يدير الثغرات في مؤسسته.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

يتجدد رائد كل ساعة وتصدر نشرته كل أحد، فتؤخذ منها أعداد الكتاب وأمثلته بتواريخها.

- القائمة العربية للثغرات التي ثبت استغلالها، وموعد معالجة كل منها (الفصل 2، التهديدات والمهاجمون)
- أمثلة حديثة على ترتيب المعالجة بدرجة الخطورة واحتمال الاستغلال وثبوته (الفصل 8، أمن الأنظمة ونقاط النهاية)
- أكثر أنواع الضعف البرمجي تكرارا كل أسبوع، بأسمائها العربية وشرح كل منها (الفصل 9، أمن التطبيقات والتطوير الآمن)

في [صفحة عن الأداة](https://cve.3li.info/about/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT for the code, see [LICENSE](LICENSE). CVE records are used under the CVE Program's terms of use, see [NOTICE](NOTICE).
