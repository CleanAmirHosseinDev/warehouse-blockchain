# Warehouse Blockchain — نسخه کاندید انتشار فاز ۱

لنگرانداختن تغییرناپذیر (tamper-evident) برای اسنپ‌شات‌های روزانه دارایی و بدهی مشتریان یک انبار کالا (اکوسیستم بورس کالای ایران)، همراه با پشتیبان‌گیری رمزگذاری‌شده و فرایند کامل بازیابی.

- **منبع حقیقت:** Microsoft SQL Server + سرویس .NET (خارج از زنجیره، در فاز بعد).
- **لایه زنجیره:** اثبات مستقل و قابل بررسی عمومی برای وجود یک اسنپ‌شات تاریخی و تغییرنکردن آن.
- **وضعیت فاز ۱:** بخش محلی (Hardhat / Anvil) کامل و تست‌شده؛ پیکربندی Arbitrum Sepolia آماده؛ **هیچ استقراری انجام نشده** و هیچ تراکنش عمومی ارسال نشده است.
- **هیچ داده واقعی روی زنجیره نیست.** فقط داده مصنوعی. این پروژه **ممیزی امنیتی نشده** و برای تولید آماده نیست.

## محدودیت‌ها (اول بخوانید)

- **ریشه مرکل به‌تنهایی پشتیبان نیست.** هش نمی‌تواند داده حذف‌شده را بازگرداند. بازیابی نیاز به بسته پشتیبان رمزگذاری‌شده، مانیفست و کلید رمز دارد. گم‌شدن salt یا کلید به معنی غیرقابل‌تأیید یا غیرقابل‌بازیابی‌شدن رکوردهاست.
- **لنگرانداختن درستی داده در زمان ثبت را اثبات نمی‌کند.** فقط نشان می‌دهد اسنپ‌شات در آن زمان وجود داشته و از آن پس تغییر نکرده است.
- **اثبات (proof)، خود رکورد را افشا می‌کند.** ادعای zero-knowledge وجود ندارد.
- **هیچ استقرار عمومی انجام نشده است.** دستورهای استقرار آماده‌اند و فقط روی زنجیره محلی Anvil تمرین شده‌اند.

## ۱. پیاده‌سازی‌شده و آینده

| بخش | وضعیت |
|---|---|
| قرارداد `DailyRootRegistry` (غیرقابل ارتقا)، نقش‌ها، نسخه‌بندی، تست‌ها | پیاده‌سازی‌شده، فقط محلی |
| نرمال‌سازی برگ V3 (واحدهای صحیح صریح)، تبدیل جلالی/میلادی | پیاده‌سازی‌شده |
| درخت Merkle سازگار با StandardMerkleTree `standard-v1`، اثبات‌ها | پیاده‌سازی‌شده |
| داده اسنپ‌شات + مانیفست عمومی (`snapshotId`، `encryptedBackupHash`) | پیاده‌سازی‌شده |
| بسته پشتیبان رمزگذاری‌شده: gzip -> AES-256-GCM، nonce، tag، اتصال با هش | پیاده‌سازی‌شده |
| چند مقصد مستقل ذخیره‌سازی + نسخه تغییرناپذیر | پیاده‌سازی‌شده (آداپتور پوشه محلی) |
| جریان انتشار: اول پشتیبان، تأیید بازخوانی، ازسرگیری idempotent، تلاش مجدد | پیاده‌سازی و تست‌شده |
| جریان بازیابی: بررسی هش، رمزگشایی، بازسازی درخت، مقایسه با زنجیره | پیاده‌سازی و تست‌شده |
| مرحله Restore | رابط + مقصد درون‌حافظه‌ای (تست/محلی). آداپتور SQL Server بیرونی است |
| یکسان‌سازی بین‌زبانی (canonicalization) | Node.js + بررسی‌کننده .NET بدون وابستگی، با بردارهای طلایی مشترک |
| اسکریپت‌های استقرار Arbitrum Sepolia | آماده، با بررسی Chain ID؛ **اجرا نشده** |
| KMS/HSM، ذخیره‌سازی شیء/WORM/آفلاین، سرویس SQL Server + .NET | **پیاده‌سازی نشده** (رابط‌ها مستند شده‌اند) |
| کیف پول مشتری، ZK، توکن‌سازی، مین‌نت | خارج از محدوده فاز ۱ |

## ۲. معماری

```
SQL Server (آینده)
  -> سرویس اسنپ‌شات روزانه (آینده)
  -> سازنده اسنپ‌شات (src/snapshot.js): نرمال‌سازی، رد کلید تکراری،
     salt تصادفی تازه ۳۲ بایتی برای هر برگ، مرتب‌سازی      [داده اسنپ‌شات]
        |                                    |
        v                                    v
  فشرده‌سازی gzip + AES-256-GCM         درخت Merkle (standard-v1)
  (src/backup.js)                       -> merkleRoot + proof
        |                                    |
        v                                    v
  بسته پشتیبان رمزگذاری‌شده            مانیفست عمومی (بدون داده مشتری):
  + encryptedBackupHash                snapshotId, businessDate, version,
        |                              recordCount, merkleRoot,
        v                              encryptedBackupHash, schemaVersion,
  مقصد ۱، مقصد ۲، نسخه تغییرناپذیر     encryptionVersion, createdAt
  (src/storage.js)                          |
        |                                   v
        |                              manifestHash = keccak256(canonical JSON)
        |                                   |
        +---------> جریان انتشار (src/publisher.js) <----+
                          ۱. ذخیره و تأیید بازخوانی همه نسخه‌ها
                          ۲. publishRoot(date, version, root,
                                         manifestHash, recordCount)
                          ۳. Arbitrum Sepolia -> رویداد RootPublished
```

زنجیره فقط ریشه، هش مانیفست، تعداد رکورد، زمان، ناشر و نسخه را نگه می‌دارد. رکوردهای مشتری، saltها و کلیدها خارج از زنجیره می‌مانند.

فایل‌های اصلی: `src/{normalize,jalali,merkle,manifest,snapshot,backup,storage,proof,recovery,publisher}.js`، `scripts/{deploy,grant-uploader,validate-deployment,local-flow,snapshot-cli,benchmark,generate-vectors}.js`، `contracts/DailyRootRegistry.sol`، `contracts/test/LeafHasher.sol` (فقط تست)، `dotnet/CanonicalVectors/`، `vectors/golden-vectors.json`.

پشته: Solidity 0.8.26 (viaIR، optimizer 200، cancun)، OpenZeppelin Contracts 5.6.1، Hardhat 2.30، ethers 6.18، `@noble/hashes` 1.8، `@openzeppelin/merkle-tree` 1.0.8 (فقط dev)، Anvil 1.3.2، Node 22، .NET 10 preview (فقط بررسی‌کننده)، Slither 0.11.3.

## ۳. قرارداد `DailyRootRegistry`

یک قرارداد تولیدی. بدون قابلیت ارتقا، بدون pause، بدون حلقه، بدون فراخوانی خارجی.

| مورد | تعریف |
|---|---|
| شناسه اسنپ‌شات | `(businessDate uint32 YYYYMMDD, version uint32)`؛ خارج از زنجیره `snapshotId = keccak256(abi.encode(businessDate, version))` |
| داده ذخیره‌شده | `root`, `manifestHash`, `recordCount`, `publishedAt`, `publisher` |
| نوشتن | `publishRoot(businessDate, version, root, manifestHash, recordCount)` — فقط `UPLOADER_ROLE` |
| قاعده نسخه | `version == latestVersion[date] + 1` (بدون تکرار، پرش، replay، تنزل)؛ همه نسخه‌ها همیشه قابل خواندن می‌مانند |
| اعتبارسنجی | تاریخ میلادی واقعی ۱۹۷۰-۰۱-۰۱ تا ۲۰۹۹-۱۲-۳۱ (با کبیسه)؛ root و manifestHash غیرصفر؛ recordCount > 0 |
| خواندن | `getRoot`, `getLatestRoot`, `latestVersion`, `totalRoots` |
| بررسی اثبات عمومی | `verifyProof(date, version, leaf, proof)` تابع view — فقط با `eth_call` |
| رویداد | `RootPublished(businessDate indexed, version indexed, root, manifestHash, recordCount, publishedAt, publisher indexed)` |
| خطاها | `ZeroUploader`, `AdminEqualsUploader`, `AdminCannotBeUploader`, `InvalidBusinessDate`, `InvalidVersion(expected, got)`, `ZeroRoot`, `ZeroManifestHash`, `InvalidRecordCount`, `RootNotFound(date, version)` و خطاهای OZ |

### کنترل دسترسی

`AccessControlDefaultAdminRules` از OpenZeppelin، سازنده `(address admin, address uploader, uint48 initialAdminDelay)`.

- `admin` فقط `DEFAULT_ADMIN_ROLE` دارد: مدیریت `UPLOADER_ROLE`، شروع/لغو/پذیرش انتقال ادمین با تأخیر. **نمی‌تواند منتشر کند.**
- `UPLOADER_ROLE` در اختیار اپراتورهای انتشار است (یک یا چند نفر). منتشر می‌کنند و نمی‌توانند نقش مدیریت کنند.
- **تفکیک نقش‌ها در `_grantRole` اعمال می‌شود.** ادمین نمی‌تواند `UPLOADER_ROLE` را به خودش بدهد (`AdminCannotBeUploader`)؛ و حسابی که `UPLOADER_ROLE` دارد نمی‌تواند `DEFAULT_ADMIN_ROLE` بگیرد (از جمله با `acceptDefaultAdminTransfer`) مگر اینکه ابتدا نقش انتشار را از او بگیرند.
- دیپلوی‌کننده هیچ نقشی ندارد مگر اینکه به‌عنوان admin یا uploader تنظیم شود.
- انتقال ادمین دو مرحله‌ای و با تأخیر است: `beginDefaultAdminTransfer` -> انتظار `defaultAdminDelay` -> `acceptDefaultAdminTransfer`؛ `cancelDefaultAdminTransfer` لغو می‌کند.
- هر دو اپراتور عملیاتی پشتیبانی می‌شوند: ادمین `UPLOADER_ROLE` را به ناشر دوم می‌دهد (`scripts/grant-uploader.js`). تست‌ها انتشار دو ناشر و ثبت `publisher` را پوشش می‌دهند.
- مدل اعتماد: فاز ۱ دو اپراتور مورد اعتماد و یک حساب ادمین دارد. multisig در کد نیست. تنظیم تولید: ادمین = multisig یا کیف پول سخت‌افزاری، کلید ناشر در KMS/HSM، انتقال ادمین با تأخیر.

## ۴. فرمت برگ، واحدها و نرمال‌سازی

طرح برگ V3 (`LEAF_DOMAIN = keccak256("WAREHOUSE_ASSET_LEAF_V3")`):

| # | فیلد | نوع | قاعده |
|---|---|---|---|
| ۱ | `leafDomain` | `bytes32` | `keccak256("WAREHOUSE_ASSET_LEAF_V3")` |
| ۲ | `salt` | `bytes32` | ۳۲ بایت تصادفی تازه برای هر برگ در هر اسنپ‌شات |
| ۳ | `customerId` | `string` | دقیقاً ۱۰ رقم ASCII |
| ۴ | `securitiesCode` | `string` | trim، NFC، طول ۱ تا ۶۴، بدون فاصله/کاراکتر کنترلی/فرمتی |
| ۵ | `warehouseCode` | `string` | همان قواعد |
| ۶ | `assetQuantity` | `uint256` | رشته ده‌دهی صحیح نامنفی، کوچک‌ترین واحد `assetUnit` |
| ۷ | `assetUnit` | `string` | فهرست بسته: `GRAM, KILOGRAM, TONNE, OUNCE, CARAT, PIECE, BALE, LITRE, SHEET, BAR, COIN` |
| ۸ | `debtAmountRial` | `uint256` | رشته ده‌دهی صحیح نامنفی، ریال ایران، بدون مقیاس |
| ۹ | `businessDate` | `uint32` | میلادی `YYYYMMDD` (UTC) |

- بدون اعشار و بدون ضریب `1e6`؛ همه مبالغ صحیح دقیق هستند.
- کلید برگ = `(customerId, securitiesCode, warehouseCode, businessDate)`؛ رکورد تکراری رد می‌شود.
- هش برگ = `keccak256(keccak256(abi.encode(types, values)))` (استاندارد OZ).
- هش گره = `keccak256(min(a,b) || max(a,b))`؛ برگ‌ها صعودی مرتب؛ چیدمان heap مانند `@openzeppelin/merkle-tree` (برای اندازه‌های ۱ تا ۱۰۰ تست شده). یک برگ: ریشه = هش برگ؛ درخت خالی رد می‌شود.
- تبدیل جلالی فقط برای ورودی/نمایش است و هرگز وارد هش نمی‌شود.

## ۵. داده اسنپ‌شات، مانیفست و canonicalization

دو سند:

1. **داده اسنپ‌شات (حساس، فقط داخل پشتیبان رمزگذاری‌شده):** `schema`، `schemaVersion`، `snapshotId`، `leafDomain`، `leafTypes`، `businessDate`، `version`، `recordCount`، `merkleRoot`، `createdAt` و `records[]` همراه salt.
2. **مانیفست (عمومی، بدون داده مشتری و بدون salt):** `schema` (`warehouse-snapshot-manifest-v4`)، `schemaVersion` (`warehouse-snapshot-v4`)، `snapshotId`، `businessDate`، `version`، `recordCount`، `merkleRoot`، `encryptedBackupHash`، `encryptionVersion`، `createdAt`.

**Canonical JSON** (زیرمجموعه پروژه از RFC 8785 / JCS): مرتب‌سازی کلیدها بر اساس واحد کد UTF-16، بدون فاصله اضافه، ترتیب آرایه حفظ می‌شود، رشته‌ها با escape استاندارد JSON، اعداد فقط صحیح امن (اعداد بزرگ به‌صورت رشته اعشاری)، ویژگی‌های `undefined` حذف می‌شوند. `manifestHash = keccak256(UTF-8(canonicalJson(manifest)))` و `encryptedBackupHash = keccak256(ciphertext bytes)`.

**بردارهای طلایی:** فایل `vectors/golden-vectors.json` با salt و IV ثابت شامل هش برگ، اسنپ‌شات، canonical JSON پاکت و مانیفست، هش‌ها، snapshotId و proof است. `test/goldenVectors.test.js` سمت Node.js را بررسی می‌کند و `dotnet/CanonicalVectors` یک بررسی‌کننده .NET بدون وابستگی (canonical JSON، keccak256، ABI) است:

```
npm run vectors:dotnet
```

نتیجه در این بازبینی: Node.js و .NET هر دو PASS (۷ بررسی .NET).

## ۶. پشتیبان‌گیری و بازیابی

### بسته پشتیبان

- جریان: canonical JSON داده اسنپ‌شات -> **فشرده‌سازی gzip** -> **AES-256-GCM** (IV تصادفی ۱۲ بایتی در هر رمزگذاری، tag احراز اصالت ۱۶ بایتی) -> پاکت:
  `{ envelopeVersion: 1, encryptionVersion: 1, algorithm: "aes-256-gcm", compression: "gzip", iv, tag, ciphertext(base64) }`.
- برای هر اسنپ‌شات دو فایل در پوشه همان اسنپ‌شات ذخیره می‌شود: `manifest.json` و `backup.enc.json` (هر دو canonical JSON).
- متن ساده پشتیبان توسط این ابزارها روی دیسک نوشته نمی‌شود؛ فقط پاکت رمزگذاری‌شده ذخیره می‌شود.
- `encryptedBackupHash = keccak256(ciphertext)` داخل مانیفست است؛ پس `manifestHash` روی زنجیره، رکورد زنجیره را به دقیقاً همان متن رمزشده متصل می‌کند.
- tag در رمزگشایی بررسی می‌شود؛ کلید اشتباه یا هر دستکاری با خطای مشخص رد می‌شود. IV هرگز تکرار نمی‌شود (nonce تصادفی ۹۶ بیتی تازه؛ تزریق IV فقط برای بردارهای طلایی است).
- **مدیریت کلید:** کد یک کلید ۳۲ بایتی می‌گیرد. کلاینت KMS/HSM پیاده‌سازی نشده (جعل نشده). نیاز تولید: کلید رمز داده از KMS/HSM و پوشش با کلید رمز کلید جداگانه؛ کلید کنار پشتیبان، در Git یا در آرگومان خط فرمان قرار نمی‌گیرد (متغیر محیطی فقط برای ابزار محلی).

### ذخیره‌سازی مستقل

رابط مقصد: `{ name, describe(), put(snapshotId, files), get(snapshotId) }`.

- `DirectoryDestination` آداپتور ارائه‌شده است. `immutable: true` رفتار write-once دارد (محتوای متفاوت برای اسنپ‌شات موجود رد می‌شود؛ بایت‌های یکسان idempotent است).
- جریان انتشار حداقل **دو مقصد مستقل به‌علاوه یک نسخه تغییرناپذیر** در مکان‌های متمایز لازم دارد (`assertDestinations`).
- ذخیره‌سازی شیء (S3-compatible)، WORM و رسانه آفلاین به آداپتور جداگانه با همین رابط نیاز دارند و **در فاز ۱ پیاده‌سازی نشده‌اند**.
- هدف عملیاتی ۳-۲-۱-۱-۰: ۳ نسخه، ۲ نوع/محیط ذخیره‌سازی، ۱ نسخه خارج از محل، ۱ نسخه تغییرناپذیر/آفلاین، ۰ خطای بازیابی تأییدنشده.

### جریان انتشار (`src/publisher.js`)

۱. ساخت اسنپ‌شات؛ اگر پشتیبان تأییدشده‌ای برای همان `snapshotId` در مقصد اول باشد و با ورودی مطابقت داشته باشد، دقیقاً همان استفاده می‌شود (ازسرگیری idempotent).
۲. در غیر این صورت مهر (seal): ساخت اسنپ‌شات، فشرده‌سازی و رمزگذاری، ساخت مانیفست.
۳. ذخیره مانیفست و پشتیبان در همه مقصدها، سپس بازخوانی هر نسخه و تأیید هش مانیفست و هش متن رمزشده.
۴. فقط پس از آن انتشار روی زنجیره.

مدیریت خطا (همه تست‌شده): خطای پشتیبان/رمزگذاری/ذخیره‌سازی/مانیفست قبل از هر تراکنش متوقف می‌شود؛ تراکنش ناموفق یا timeout هرگز پشتیبان را حذف نمی‌کند؛ تلاش مجدد ابتدا وضعیت زنجیره را می‌خواند و اگر تلاش قبلی ثبت شده باشد `already-published` برمی‌گرداند؛ اجرای مجدد پس از خطای جزئی همان پشتیبان ذخیره‌شده را استفاده می‌کند (salt و root تغییر نمی‌کند)؛ تعارض (همان نسخه با محتوای متفاوت) بدون دست‌زدن به پشتیبان رد می‌شود.

### جریان بازیابی (`src/recovery.js`)

بررسی‌های جدا و مستقل:

۱. اعتبار شکل مانیفست.
۲. برابری هش ciphertext با `manifest.encryptedBackupHash`.
۳. رمزگشایی (بررسی tag در AES-256-GCM) و gunzip؛ کلید از فرایند مدیریت کلید گرفته می‌شود.
۴. تعلق داده رمزگشایی‌شده به مانیفست (`snapshotId`، تاریخ، نسخه، تعداد، ریشه، createdAt).
۵. بازسازی درخت Merkle و مقایسه ریشه محلی با ریشه مانیفست و تعداد رکورد.
۶. مقایسه هش مانیفست با هش مورد انتظار/روی زنجیره.
۷. مقایسه با رکورد زنجیره: ریشه، manifestHash، recordCount، هویت اسنپ‌شات.
۸. بازیابی رکوردها با رابط مقصد `{ restore(snapshotId, records), read(snapshotId) }` و اعتبارسنجی بازیابی (تعداد، کلید تکراری، برابری فیلدها) در نتیجه جداگانه `restoreSnapshot`.

`MemoryRestoreTarget` فقط برای تست/محلی است. **آداپتور بازیابی SQL Server بیرونی است و پیاده‌سازی نشده.** موفقیت در بررسی Merkle هرگز به‌معنی موفقیت restore گزارش نمی‌شود.

## ۷. بازبینی امنیتی

| شدت | یافته | وضعیت |
|---|---|---|
| متوسط | رویداد و رکورد، حساب منتشرکننده را ثبت نمی‌کرد | رفع شد: `publisher` ذخیره و (indexed) emit می‌شود |
| متوسط | ادمین می‌توانست `UPLOADER_ROLE` را به خودش بدهد و تفکیک نقش را بشکند؛ انتقال ادمین به ناشر نقش‌ها را ادغام می‌کرد | رفع شد: `_grantRole` هر دو جهت را مسدود می‌کند؛ تست اضافه شد |
| متوسط | مانیفست به پشتیبان رمزشده متصل نبود؛ هش ciphertext و فشرده‌سازی قبل از رمزگذاری و جریان idempotency نبود | رفع شد: `encryptedBackupHash`، gzip قبل از AES-GCM، جریان اول‌پشتیبان، تست ازسرگیری/تلاش مجدد |
| متوسط | خروجی CLI دستور publish داده اسنپ‌شات و saltها را چاپ می‌کرد | رفع شد: فقط خلاصه عمومی چاپ می‌شود |
| کم | نسخه `latestVersion + 1` است، پس دو ناشر هم‌زمان نمی‌توانند مسابقه بدهند؛ ناشر دوم باید نسخه بعدی را بخواند و منتشر کند (مدل روزانه، بدون ریسک مالی) | پذیرفته و مستند |
| کم | نسخه‌های قدیمی پس از اصلاح باطل نمی‌شوند؛ مصرف‌کننده باید نسخه مورد اعتماد یا آخرین نسخه را انتخاب کند | پذیرفته و مستند؛ نگه‌داری همیشگی طبق نیاز |
| اطلاعاتی | Slither 0.11.3: صفر High، صفر Medium؛ ۳۸ مورد اطلاعاتی/کم در کتابخانه‌های OZ و ابزار تست | بررسی و پذیرفته شد |
| فرایند | بدون ممیزی مستقل، بدون KMS/HSM، بدون multisig؛ کلیدها در اسکریپت‌ها مبتنی بر env هستند | **باز** — قبل از تولید لازم است |

موارد بررسی و پوشش‌داده‌شده با تست: انتشار غیرمجاز، ارتقای نقش، لغو نقش، ترکیب نامعتبر نقش‌ها، نسخه تکراری/replay/پرش، ریشه/هش/تعداد نامعتبر، دستکاری برگ/salt/proof، عدم تطابق مانیفست، عدم تطابق هش پشتیبان، تکرار nonce (IV تازه)، کلید/tag اشتباه، دستکاری canonicalization، بازه/سرریز اعداد صحیح، reentrancy (بدون فراخوانی خارجی)، محتوای رویداد، پیکربندی شبکه (فقط Arbitrum Sepolia با بررسی Chain ID)، مدیریت کلید خصوصی (فقط env و بدون لاگ).

## ۸. نتایج تست

همه بررسی‌ها روی همین ماشین Windows اجرا شد:

| بررسی | نتیجه |
|---|---|
| `npm test` | **۹۸ موفق، ۰ ناموفق** |
| `npm run coverage` | `DailyRootRegistry.sol`: ۱۰۰٪ statements، ۱۰۰٪ functions، ۱۰۰٪ lines، ۸۷.۵٪ branches |
| `npm run local:flow` (Anvil) | **LOCAL FLOW: PASS** |
| `npm run vectors:dotnet` | **PASS** (۷ از ۷) |
| `npm run gas` | موفق (جدول §۹) |
| `npm run bench` | موفق (جدول §۹) |
| Slither | ۰ High، ۰ Medium، ۳۸ اطلاعاتی/کم |
| `npm audit --omit=dev` | ۰ آسیب‌پذیری |
| تمرین اسکریپت استقرار روی Anvil محلی | deploy -> بررسی نقش‌ها -> اعطای ناشر دوم -> اعتبارسنجی: PASS |
| آزمون CLI روی Anvil محلی | publish -> proof -> verify -> recover -> hash-manifest: `valid: true` |
| استقرار روی تست‌نت عمومی | **انجام نشد** (ممنوع) |

فایل‌های تست: `DailyRootRegistry.test.js`، `merkle.test.js`، `snapshot.test.js`، `backup.test.js`، `proof.test.js`، `leafInterop.test.js`، `e2e.test.js` (جریان کامل، idempotency، تلاش مجدد، timeout، تعارض، پرش نسخه، دستکاری، خطای restore)، `goldenVectors.test.js`، `normalize.test.js`، `jalali.test.js`.

`npm run local:flow` برای این موارد PASS چاپ می‌کند: تفکیک نقش؛ اعطای ناشر دوم توسط ادمین؛ سه نسخه پشتیبان تأییدشده؛ تطابق رکورد زنجیره با مانیفست و ناشر؛ اثبات محلی؛ اثبات روی زنجیره؛ افشای فقط یک برگ؛ رد برگ دستکاری‌شده؛ بازیابی پشتیبان و تطابق با ریشه زنجیره؛ تطابق هش مانیفست؛ اعتبارسنجی رکوردهای بازیابی‌شده؛ idempotent بودن ارسال تکراری؛ اصلاح v2 توسط اپراتور دوم؛ معتبر ماندن اثبات v1؛ حفظ v1؛ رد replay؛ رد ناشناس.

## ۹. بنچمارک کارایی

دستور: `npm run bench`؛ داده مصنوعی. محیط: 13th Gen Intel Core i5-13500H (۱۶ پردازنده منطقی)، ۱۳.۲ گیگابایت RAM، Windows 11 x64، Node.js v22.16.0. بدون I/O دیسک و شبکه.

| فاز | اندازه | نتیجه |
|---|---|---|
| هش برگ‌ها | ۱٬۰۰۰٬۰۰۰ | ۱۰۶٬۲۳۵ ms |
| ساخت درخت Merkle | ۱٬۰۰۰٬۰۰۰ | ۱۹٬۰۹۷ ms |
| مجموع درخت | ۱٬۰۰۰٬۰۰۰ | ۱۲۵٬۳۳۲ ms؛ اوج RSS ۱٬۲۵۶.۲ MB؛ طول proof 20؛ بررسی proof 1 ms |
| ساخت اسنپ‌شات (نرمال‌سازی + salt + مرتب‌سازی + درخت) | ۱۰۰٬۰۰۰ | ۱۳٬۴۲۶ ms |
| مهر (ساخت + gzip + AES-256-GCM + مانیفست) | ۱۰۰٬۰۰۰ | ۱۴٬۳۵۶ ms (بخش رمزگذاری ~۹۳۰ ms) |
| اندازه ciphertext | ۱۰۰٬۰۰۰ | ۵٬۰۸۱٬۶۱۴ بایت |
| رمزگشایی + gunzip | ۱۰۰٬۰۰۰ | ۷۴۲ ms |
| تأیید کامل بازیابی (هش + رمزگشایی + بازسازی + مقایسه ریشه) | ۱۰۰٬۰۰۰ | ۱۳٬۳۸۹ ms |
| ساخت proof | ۱۰۰٬۰۰۰ | ۱۲٬۷۴۰ ms؛ بررسی ۲ ms؛ طول ۱۷ |
| بازیابی درون‌حافظه‌ای + اعتبارسنجی | ۱۰۰٬۰۰۰ | ۸۷۶ ms |
| گس `publishRoot` | — | کمینه ۱۲۸٬۴۰۷ / بیشینه ۱۶۲٬۶۳۱ / میانگین ۱۵۳٬۸۵۰ |
| گس استقرار قرارداد | — | ۱٬۳۲۳٬۰۸۳ |

روزی یک تراکنش ریشه، مستقل از تعداد رکورد (۱۰۰٬۰۰۰ رکورد = ۱ تراکنش). بنچمارک ۱٬۰۰۰٬۰۰۰ رکورد در این محیط ممکن است؛ فاز پشتیبان/بازیابی با ۱۰۰٬۰۰۰ رکورد اندازه‌گیری شد (پشتیبان کامل ۱ میلیون رکورد اندازه‌گیری نشد و ادعای برون‌یابی نمی‌شود).

## ۱۰. استقرار — فقط Arbitrum Sepolia

| مورد | مقدار |
|---|---|
| شبکه | Arbitrum Sepolia Testnet |
| Chain ID | 421614 (قبل از هر تراکنش از RPC بررسی می‌شود) |
| RPC | `https://sepolia-rollup.arbitrum.io/rpc` |
| کاوشگر | `https://sepolia.arbiscan.io/` |
| قرارداد | `DailyRootRegistry` (غیرقابل ارتقا) |
| آرگومان‌های سازنده | `(address admin, address uploader, uint48 initialAdminDelay)` |
| کامپایلر | solc 0.8.26، optimizer 200، viaIR، evmVersion cancun |

متغیرهای `.env` لازم (فقط جای‌نگهدار در `.env.example`؛ `.env` در gitignore): `ARBITRUM_SEPOLIA_RPC_URL`، `DEPLOYER_PRIVATE_KEY`، `ADMIN_ADDRESS`، `UPLOADER_ADDRESS`، `UPLOADER2_ADDRESS` (اختیاری)، `ADMIN_TRANSFER_DELAY`، `ARBISCAN_API_KEY`، `CONTRACT_ADDRESS`، `ADMIN_PRIVATE_KEY` (فقط اعطای نقش)، `UPLOADER_PRIVATE_KEY` (فقط انتشار)، `BACKUP_ENCRYPTION_KEY` (فقط محلی؛ تولید باید KMS/HSM باشد).

نقش‌ها: **Admin** فقط مدیریت نقش؛ **Uploader 1** ناشر؛ **Uploader 2** ناشر دوم که ادمین بعد از استقرار اعطا می‌کند؛ دیپلوی‌کننده گس می‌دهد و نقشی نمی‌گیرد.

دستورها (آماده، **روی شبکه عمومی اجرا نشده**):

```bash
# ۱. استقرار (نام شبکه، chainId 421614، آدرس‌ها، نقش‌ها و بایت‌کد را بررسی می‌کند)
npm run deploy:arbitrumSepolia

# ۲. تأیید سورس
npx hardhat verify --network arbitrumSepolia <CONTRACT_ADDRESS> "<ADMIN_ADDRESS>" "<UPLOADER_ADDRESS>" <DELAY_SECONDS>

# ۳. اعطای ناشر دوم (با کیف پول ادمین)
ADMIN_PRIVATE_KEY=... npm run grant-uploader -- --network arbitrumSepolia --contract <CONTRACT_ADDRESS> --account <UPLOADER2_ADDRESS>

# ۴. اعتبارسنجی فقط‌خواندنی
CONTRACT_ADDRESS=<CONTRACT_ADDRESS> ADMIN_ADDRESS=<ADMIN_ADDRESS> \
UPLOADER_ADDRESS=<UPLOADER_ADDRESS> UPLOADER2_ADDRESS=<UPLOADER2_ADDRESS> \
npm run validate:deploy -- --network arbitrumSepolia

# ۵. انتشار آزمایشی فقط با داده مصنوعی (اول پشتیبان، ۲ مقصد + تغییرناپذیر)
UPLOADER_PRIVATE_KEY=... BACKUP_ENCRYPTION_KEY=... npm run snapshot:publish -- \
  --input <synthetic-records.json> --date <YYYYMMDD> --version 1 \
  --dest <dir1> --dest <dir2> --immutable <dir3> \
  --rpc https://sepolia-rollup.arbitrum.io/rpc --contract <CONTRACT_ADDRESS>

# ۶. بازخوانی اسنپ‌شات و تأیید تراکنش در Arbiscan
npm run validate:deploy -- --network arbitrumSepolia --date <YYYYMMDD> --version 1
```

اعتبارسنجی پس از استقرار باید تأیید کند: بایت‌کد وجود دارد، `defaultAdmin` همان ادمین است، ادمین `DEFAULT_ADMIN_ROLE` دارد و `UPLOADER_ROLE` ندارد، هر ناشر `UPLOADER_ROLE` دارد و ادمین نیست، انتشار آزمایشی خوانده می‌شود و تراکنش در `https://sepolia.arbiscan.io/tx/<TX_HASH>` دیده می‌شود. هنوز هیچ هش تراکنش یا آدرس قراردادی وجود ندارد چون استقرار عمومی انجام نشده است.

تمرین محلی (اجراشده، غیرعمومی): `anvil --port 8545` سپس `deploy:local`، `grant-uploader`، `validate:deploy` — همه PASS.

## ۱۱. اقدامات دستی باقی‌مانده

۱. بازبینی حقوقی/تحریمی قبل از هر استفاده روی زنجیره عمومی.
۲. ساخت کیف پول ادمین (multisig/سخت‌افزاری)، ناشر اول و ناشر دوم؛ شارژ دیپلوی‌کننده برای گس Arbitrum Sepolia.
۳. بازبینی انسانی این کاندید انتشار و سپس تأیید صریح استقرار.
۴. اجرای دستورهای §۱۰ روی Arbitrum Sepolia و ثبت آدرس قرارداد و هش تراکنش‌ها.
۵. مدیریت کلید تولید: KMS/HSM برای کلید رمز پشتیبان (جدایی DEK/KEK) و کلیدهای امضا؛ حذف کلیدهای env در تولید.
۶. پیاده‌سازی و تست آداپتورهای واقعی ذخیره‌سازی مستقل (ذخیره‌سازی شیء، WORM، نسخه آفلاین).
۷. پیاده‌سازی و تست آداپتور بازیابی SQL Server با رابط `{ restore, read }` و اتصال سرویس روزانه .NET با بردارهای طلایی.
۸. ممیزی امنیتی مستقل قبل از مین‌نت یا داده واقعی.
۹. آزمون یک بازیابی واقعی از نسخه‌های خارج از محل/تغییرناپذیر (۳-۲-۱-۱-۰: صفر خطای بازیابی تأییدنشده).

## ۱۲. خلاصه دستورها

```bash
npm test                  # ۹۸ تست
npm run coverage          # پوشش قرارداد
npm run local:flow        # جریان کامل روی Anvil
npm run gas               # گزارش گس
npm run bench             # بنچمارک
npm run vectors:dotnet    # تأیید بردارهای طلایی در .NET
npm run snapshot:build    # ساخت manifest.json + backup.enc.json
npm run snapshot:publish  # انتشار اول‌پشتیبان روی Arbitrum Sepolia
npm run snapshot:proof    # ساخت اثبات تک‌برگ از پشتیبان رمزشده
npm run snapshot:verify   # بررسی اثبات محلی یا روی زنجیره (eth_call)
npm run snapshot:recover  # تأیید و بازیابی از نسخه‌های ذخیره‌شده
```
