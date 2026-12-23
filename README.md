# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> رائد | Raed

<!-- film -->
![Ten seconds of Raed: a search for Fortinet, then the record of one vulnerability with its Arabic summary, its original description and its score](docs/about/flow.gif)

Every new vulnerability with a summary in Arabic, updated every hour.

**[Open it](https://cve.3li.info/)** | [How it works](https://cve.3li.info/about/en/) | [بالعربية](#بالعربية)
<!-- /film -->

<div dir="rtl">

## بالعربية

<!-- film-ar -->
كل ثغرة جديدة مع ملخصها بالعربية، والقائمة تتجدد كل ساعة.

**[افتحها](https://cve.3li.info/)** | [شرحها](https://cve.3li.info/about/)
<!-- /film-ar -->

يقرأ رائد كل ساعة ما ينشره برنامج CVE ثم يكتب خلاصته بالعربية، ومعها درجة الخطورة واحتمال الاستغلال وهل أدرجت الثغرة في قائمة المستغلة فعليا، ويبقى الوصف الأصلي كما نشرته جهة الترقيم لأنه المرجع.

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

Raed is an Arabic edition of the CVE List. Every hour it reads what the CVE Program has published and summarises each record in Arabic from its own fields: the weakness type, the CVSS vector, the product and the vendor. The summary is not a machine translation, and the original description stays beside it unchanged, with the CVSS score, the EPSS probability, the SSVC decision points and the CISA known exploited status.

The site also holds a weekly digest, the list of numbering authorities in Arabic, a CVSS 3.1 calculator, a watch list that stays in the browser and an application kit for a first Arab numbering authority. The data is plain JSON.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 8 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), asks for exposed systems to be patched within days. The examples of what to fix first come from Raed, each with its date.

Raed is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## في كتابي

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في الفصل الثامن من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) أن ثغرة متوسطة يستغلها المهاجمون في خادم مكشوف تسبق ثغرة حرجة في نظام معزول، وأمثلة هذا الترتيب آخذها من رائد بتاريخها.

رائد من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT for the code, see [LICENSE](LICENSE). CVE records are used under the CVE Program's terms of use, see [NOTICE](NOTICE).
