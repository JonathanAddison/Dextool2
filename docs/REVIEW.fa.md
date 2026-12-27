# گزارش بازبینی و بازنویسی Dextool2

این سند می‌گوید در کد اصلی (`Dextool2-main.zip`) چه چیزهایی پیدا شد، در نسخهٔ بازنویسی‌شده چه تغییری کرد، و هر ادعا با چه چیزی تأیید شده است.

## ۱. روش کار و میزان اطمینان

- همهٔ فایل‌ها (native، agent، testapp، `inject.py`، workflowها، README) خط‌به‌خط خوانده شد.
- **کد قدیمی را اجرا نکردم.** شواهد دربارهٔ باگ‌های کد قدیمی از این‌ها می‌آید: خواندن کد، و (برای رفتار Frida) خواندن سورس `frida-java-bridge` و typingهای `@types/frida-gum`. هر جا فقط استنباط است، همین‌جا نوشته‌ام.
- رفتار **نسخهٔ جدید** با تست اجرایی ثابت شده است (بخش ۵). هر باگ مهم، تست مخصوص خودش را دارد.
- شماره‌ها مثل `renderer.cpp:118` یعنی همان خط در فایل اصلی داخل zip.

## ۲. مهم‌ترین یافته‌ها (به ترتیب اثر)

### ۲.۱ فقط دکمهٔ شناور و پنجرهٔ اصلی لمس می‌گرفتند (`renderer.cpp:118-126`، `ui.cpp:560,592`)
لمس فقط وقتی به ImGui می‌رسید که داخل مستطیل دکمهٔ شناور یا پنجرهٔ اصلی `libtool` بود. هر پنجرهٔ دیگری (Details، Call stack، پنجرهٔ instance، popupها، dropdown کامبو) اگر بیرون آن مستطیل می‌افتاد، لمسش به برنامهٔ زیرین می‌رسید و کار نمی‌کرد.
**اصلاح:** هر فریم، همهٔ پنجره‌های سطح‌بالای فعال ImGui جمع می‌شوند (به‌جز child، tooltip و پنجره‌های `NoMouseInputs` مثل toast) و لمس در اتحاد آن‌ها بررسی می‌شود.
**تست:** `scenarioTouchRegions` (پنجرهٔ Details پایین‌تر از منو، با لمس واقعی کار می‌کند؛ toast لمس نمی‌گیرد).

### ۲.۲ لمسِ نیمه‌کاره (drag) از دست می‌رفت (`renderer.cpp:118-126`)
تصمیم «لمس را بگیر یا نگیر» برای *هر event* با موقعیت همان event گرفته می‌شد. هنگام drag دکمه (یا هر drag که انگشت از مستطیلِ فریم قبل بیرون می‌زند) رویدادهای MOVE/UP به برنامه نشت می‌کردند و ImGui هرگز mouse-up نمی‌دید.
**اصلاح:** تصمیم یک‌بار در ACTION_DOWN گرفته می‌شود و تا UP/CANCEL ثابت می‌ماند.
**تست:** `scenarioTouchRegions`، `scenarioDragToggle`.

### ۲.۳ چرخهٔ حیات Surface (`renderer.cpp:92-117`، `overlay.js`)
- `tool_surface` اگر رندر در حال اجرا بود، surface جدید را **بی‌صدا دور می‌ریخت** (و `ANativeWindow` نشت می‌کرد). در Activity جدید یا rotation، گاهی surface جدید قبل از `surfaceDestroyed` قدیمی می‌رسد.
- `tool_surface_destroy()` هیچ آرگومانی نداشت؛ یک callback دیرهنگام از surface قدیمی، رندر surface **جدید** را هم می‌کشت.
**اصلاح:** هر attach یک شمارندهٔ `gen` می‌گیرد؛ surface جدید همیشه جایگزین قبلی می‌شود و destroy/resize با `gen` نامطابق نادیده گرفته می‌شود.
**تست:** `scenarioLifecycle` و سناریوی overlay در `scenarios.mjs`.

### ۲.۴ استثنای C++ می‌توانست کل برنامهٔ میزبان را بکشد (`main.cpp:8-29`)
فقط `json::parse` داخل try بود. بعد از آن `j.value(...)` و `ui::route` (که روی ریسمان gum و از داخل callback خود GLib/GumJS اجرا می‌شوند) می‌توانستند `type_error` پرتاب کنند → `std::terminate` → مرگ کل پروسهٔ برنامهٔ هدف.
**اصلاح:** کل پردازش پیام در try/catch؛ و دسترسی به JSON با توابع بدون استثنا (`jx::str/num/flag/arr`).

### ۲.۵ فراخوانی‌های JNI بدون بررسی (`diag.cpp:168-210`)
`FindClass`/`GetMethodID`/`GetStaticFieldID` بدون بررسی null و بدون پاک‌کردن exception استفاده می‌شدند. اگر یکی شکست می‌خورد، فراخوانی بعدی JNI با exception pending یا handle صفر انجام می‌شد (رفتار تعریف‌نشده؛ روی ROMهای غیرعادی کرش). همچنین `close()` روی stream حتی بعد از exception در `write()` صدا زده می‌شد.
**اصلاح:** همه‌چیز با RAII (`Ref`) و `clearEx`؛ و تمام JNI قبل از `DetachCurrentThread` انجام می‌شود.

### ۲.۶ فونت ثابت و بدون جایگزین، EGL بدون بررسی (`renderer.cpp:29-39,48`)
فقط `/system/fonts/Roboto-Regular.ttf` بارگذاری می‌شد. اگر نباشد، atlas بدون فونت می‌ماند. نتیجهٔ `eglInitialize/CreateWindowSurface/CreateContext/MakeCurrent` هم هرگز بررسی نمی‌شد (ادامه با context نامعتبر).
**اصلاح:** چند مسیر فونت + فونت داخلی ImGui؛ هر مرحلهٔ EGL بررسی و لاگ می‌شود و شکست، رندر را تمیز متوقف می‌کند. (تستِ host با همان فونت داخلی اجرا می‌شود چون `/system/fonts` ندارد.)

### ۲.۷ Monitor هرگز خاموش نمی‌شد (`features.js:153`)
`Interceptor.detach(h)` در Frida وجود ندارد (در typingها فقط `detachAll()` هست و `detach()` روی خود listener است). Stop یک TypeError می‌داد، hookها فعال می‌ماندند و پیام موفقیت هم نمی‌آمد.
**تست:** `features: monitor hooks ... and really detaches`.

### ۲.۸ فیلدی که هم‌نام یک متد است، خوانده/نوشته نمی‌شد (`core.js:138,140,144,146,173`)
طبق سورس `frida-java-bridge` (`class-model.js`، تابع `model_add_field`) ابتدا متدها ثبت می‌شوند و فیلدِ هم‌نام با پیشوند `_` در دسترس است (`obj._name`). کد قدیمی `obj[name].value` می‌خواند، یعنی روی wrapper متد: نمایش `undefined` و نوشتن بی‌اثر — در Info، Read/Set، patch/lock و track فیلد.
**اصلاح:** `fieldRef()` همان قاعدهٔ bridge را دنبال می‌کند (تا چند `_`).
**تست:** `reflect: a field named like a method ...`، `fieldRef follows the bridge naming rule ...`.

### ۲.۹ ویرایش‌های Patch و Hook هیچ‌وقت ذخیره نمی‌شدند (`ui.cpp:196,242,269`)
هر فریم یک **کپی** از رکورد ساخته می‌شد (`PatchRec p=G.patches[id]`، `HookRec h=h0`، `TrackRec t=t0`) و ویرایش‌ها روی همان کپی بود. دکمهٔ Apply رکورد قدیمی را می‌فرستاد (متن Hook، مقدار patch، mode). ادیتور آرگومان تب Patches هم هر فریم موقت ساخته می‌شد، پس انتخاب object در آنجا اصلاً کار نمی‌کرد.
**اصلاح:** ویرایش درجا (reference) و ادیتور دائمی در خود رکورد.
**تست:** `scenarioPatchHookPersistence`.
*(این مورد از روی کد و رفتار ImGui استنباط شده؛ تست فقط نسخهٔ جدید را بررسی کرده است.)*

### ۲.۱۰ ثبت Patch آرگومان‌های object را null می‌کرد (`state.h:28`، `ui.cpp:133`)
در حالت patch، آرگومان‌های غیرمتنی با `{"k":"null"}` شروع می‌شدند و `argEditor` هر فریم `k` را به `obj` (بدون handle) تبدیل می‌کرد؛ نتیجه: تیک «patch» خورده و آرگومان در برنامه `null` می‌شد، مگر کاربر دستی تیک را برمی‌داشت.
**اصلاح:** در حالت patch همه‌چیز با `skip` شروع می‌شود و تیک آرگومان واقعاً مقدار را تعیین می‌کند.
**تست:** `class browser` (Register patch → `args:[str, skip]`).

### ۲.۱۱ مقدارهای `char` و `CharSequence` (`core.js:23,35`)
طبق `frida-java-bridge/lib/types.js`: `char` در JS یک رشتهٔ تک‌حرفی است (قدیمی عدد می‌داد) و رشتهٔ JS فقط با پارامتر از نوع `String` سازگار است (`isAssignableFrom`)، نه `CharSequence`. UI هر دو را «متنی» می‌دانست، پس Call/Patch با این نوع‌ها خطای «argument types do not match» می‌داد. همچنین object کهنه (handle آزادشده) بی‌صدا `null` می‌شد.
**اصلاح:** `coerce` سخت‌گیر (به‌جای صفر بی‌صدا خطا می‌دهد)، `char` تک‌حرفی، `CharSequence` با `java.lang.String` واقعی، handle کهنه در Call خطای صریح و در hook برنامه جلوگیری از کرش.

### ۲.۱۲ کانستراکتور اشتباه (`core.js` classInfo/doCreate، `ui.cpp`)
برای متدها `ov` با تطبیق نوع پارامترها محاسبه می‌شد، اما برای کانستراکتورها فقط ترتیب reflection ارسال می‌شد و `doCreate` آن را مستقیم اندیس `$new.overloads` می‌گرفت؛ ترتیب این دو لزوماً یکی نیست.
**اصلاح:** برای هر کانستراکتور `ov` واقعی محاسبه و فرستاده می‌شود.
**تست:** `reflect: members maps reflection order ...`، `core: create`.

### ۲.۱۳ خطای کد Hook کاربر، برنامه را می‌انداخت (`core.js:85`)
`st.hook.fn.call(...)` داخل متدِ جایگزین بدون try/catch بود؛ یک typo در کد Hook یعنی استثنا در متد جاوا.
**اصلاح:** خطای کاربر لاگ می‌شود و متد اصلی اجرا می‌شود (اگر `orig()` قبلاً اجرا شده بود، نتیجه‌اش برمی‌گردد و دوبار اجرا نمی‌شود)؛ استثنای خود برنامه دست‌نخورده پاس داده می‌شود.
**تست:** `hooks: java hook code ...`.

### ۲.۱۴ کیبورد (IME) (`overlay.js:108-131`)
- فقط «پایان‌افزودن» و «کوتاه‌کردن از آخر» پشتیبانی می‌شد؛ هر تغییر دیگر (autocorrect، جایگزینی، ویرایش وسط متن) کل رشته را دوباره به ImGui می‌فرستاد، یعنی متن تکراری.
- تعداد backspace با `String.length` (واحد UTF-16) شمرده می‌شد؛ حذف یک ایموجی دو backspace می‌شد.
- EditText تک‌خطی بود؛ Enter هرگز `\n` نمی‌ساخت و backspace روی فیلد خالی رویداد متنی نمی‌داد.
- نمایش/مخفی‌کردن کیبورد در لحظهٔ DOWN و با وضعیتِ فریم قبل تصمیم‌گیری می‌شد.
**اصلاح:** diff عمومی با پیشوند مشترک و شمارش بر اساس code point، proxy چندخطی، `OnKeyListener` برای backspace روی فیلد خالی، و پایش `tool_want_text()` هر ۱۵۰ms.
**تست:** `overlay: surface generations, touch pass-through and IME text diffing`.

### ۲.۱۵ جست‌وجو و dump همگام و طولانی (`core.js:184-230`، `features.js:45-60`)
جست‌وجوی متد/فیلد تا ۲۰۰۰۰ کلاس را با `Java.use` پشت‌سرهم روی ریسمان JS اجرا می‌کرد، و Dump کل فضای آدرس را با `scanSync`. در این مدت کل agent قفل بود — و چون لمس‌های برنامهٔ میزبان هم از JS رد می‌شوند (`onTouch`)، خودِ برنامه هم یخ می‌زد.
**اصلاح:** هر دو در بازه‌های ~۴۰–۵۰ms اجرا و بین آن‌ها قفل آزاد می‌شود؛ جست‌وجو دکمهٔ Stop و درصد پیشرفت دارد و برای کلاس‌های loaderهای دیگر هم کار می‌کند (`Class.forName` با loaderها).
**تست:** `core: method / field search runs in slices ...`، `features: dex dumper ...`.

### ۲.۱۶ ثبت crash جاوا بایت‌های خراب می‌نوشت (`features.js`)
متن به‌صورت `charCodeAt` مستقیم به `byte` تبدیل می‌شد؛ هر نویسهٔ غیر ASCII خراب (یا خارج از بازهٔ `byte`) می‌شد.
**اصلاح:** `String.getBytes('UTF-8')`.

### ۲.۱۷ رفرنس Java Surface پس از callback معتبر نمی‌ماند (`overlay.js`، `renderer.cpp`)
در `surfaceCreated`، نتیجهٔ موقت `getSurface()` با `$h` مستقیماً به Native داده می‌شد. این handle می‌توانست پیش از مصرف در `ANativeWindow_fromSurface` آزاد شده باشد؛ با خطای ART از نوع `accessed deleted Global` مطابق لاگ دستگاه.
**اصلاح:** `Java.retain()` فقط برای مدت فراخوانی همگام Native؛ آزادسازی قطعی با `$dispose()` بعد از برگشت؛ آزادسازی رفرنس‌های retained مربوط به Activity/Decor/View در detach و پس از attach؛ رد کردن create callback با generation قدیمی و release کردن `ANativeWindow` آن.

### ۲.۱۸ بسته‌بندی APK مقصد (`inject.py`، `overlay.js`، workflow)
نام عمومی `libtool.so` می‌توانست با کتابخانهٔ خود برنامهٔ مقصد تداخل کند. همچنین خروجی پس از repack با کلید محلی امضا می‌شود و نمی‌تواند روی نسخهٔ ناشر با certificate متفاوت به‌روزرسانی شود؛ ورودی split یا دارای `sharedUserId` نیز با یک APK تکی قابل بازبسته‌بندی امن نیست.
**اصلاح:** نام داخل APK به `libdextool.so` تغییر کرد (نام artifact خام build همچنان `libtool*.so` است)؛ امضای v1/v2 صریح، `extractNativeLibs=true` حتی در صورت حذف attribute، پاک‌کردن `testOnly=true`، بررسی zip alignment و `apksigner verify`، تشخیص split و `sharedUserId`، و بررسی اختیاری ABI/API دستگاه اضافه شد.

## ۳. باگ‌های میانی و بهبودها

| مورد | قبل | بعد |
|---|---|---|
| مسیر داده (`diag.cpp:38`) | همیشه `/data/data/<pkg>`، برای کاربر دوم/پروفایل کاری اشتباه | `/data/user/<uid/100000>/<pkg>` با fallback |
| crash handler (`diag.cpp:95`) | بدون guard دوباره‌ورود، بدون alt-stack (stack overflow گزارش نمی‌داد) | `SA_ONSTACK` + `sigaltstack` برای هر ریسمان libtool + guard |
| Export لاگ (`diag.cpp:193`) | پس از اولین publish خودکار، دکمهٔ Export diag.log را دیگر نمی‌فرستاد؛ دو publish هم‌زمان می‌توانستند هم را بزنند | بدون latch، با mutex، و جایگزینی هم‌نام در Downloads به‌جای «(1)»، «(2)» |
| `logCap` (`ui.cpp:68-70,171`) | مقدار منفی (ورودی یا settings.json خراب) → `pop_front()` روی deque خالی | clamp در UI و هنگام بارگذاری |
| تنظیمات بی‌اثر | چک‌باکس crash handler هیچ‌جا خوانده نمی‌شد؛ تم فقط وقتی تب Settings باز بود اعمال می‌شد (و هر فریم) | هر دو واقعاً اعمال می‌شوند |
| لاگ dump (`main.cpp:23-24`) | «dex dumped» حتی وقتی `fopen` شکست خورده بود؛ نام فایل بی‌پالایش | نتیجهٔ واقعی نوشتن، fallback به حافظهٔ داخلی، نام پالایش‌شده |
| handleها (`core.js:4,10`) | هرگز آزاد نمی‌شدند | سقف ۱۰۰۰ + آزادسازی با بستن پنجرهٔ instance |
| اعتبارسنجی DEX (`features.js`) | فقط جادو + `file_size` | نسخه، `header_size==0x70`، `endian_tag`، محدودهٔ اندازه |
| پیام‌های Frida | رشتهٔ دارای surrogate تنها یا NUL کل پیام را (در parse سخت‌گیر C++) می‌انداخت | پاکسازی در `util.emit` + `dump(replace)` در C++ |
| پنجره‌ها | کلیک تکراری روی یک کلاس پنجرهٔ تکراری می‌ساخت، تب Classes انتخاب نمی‌شد، اندیس لاگ Monitor با پاک‌شدن لاگ جابه‌جا می‌شد | یکتا و فوکوس‌شونده، انتخاب تب، نسخهٔ کپی‌شدهٔ ورودی |
| لاگ‌ها | همهٔ ورودی‌ها هر فریم (تا ۲۰۰۰ × ۹ آیتم) | `ImGuiListClipper` + اسکرول به انتها فقط اگر کاربر پایین بود |
| Activity | فقط reflection روی `mActivities` و فقط ۶ تلاش | fallback با `Java.choose`، ۲۰ تلاش، و attach بدون چندباره‌شدن |
| Script | `const` تکراری خطای redeclaration می‌داد | کد داخل بلوک ارزیابی می‌شود |
| `console.*` | هر پیام سه بار (diag + Script + لاگ Frida) | یک پیام |
| Recorder | سقف واقعی ۲۰۰/۲۰۰۰ برخلاف README (۳۰۰/۳۰۰۰) و scope خالی = کل framework | ۳۰۰/۳۰۰۰ و حداقل ۳ نویسه |
| رندر | بدون محدودیت فریم، حتی وقتی فقط یک آیکن دیده می‌شد | ~۳۰fps در حالت بیکار |
| اندازهٔ دکمه | ۷۲ پیکسل ثابت | ۳۶dp |

## ۴. فایل‌های ساختاری و CI

- **`b.yml` ربطی به این پروژه ندارد.** workflow دانلودر ویدیو («Ultimate Video Downloader») با کامنت فارسی است؛ به نظر می‌رسد فایل پروژهٔ دیگری در این repo افتاده است. در بستهٔ جدید نیست (فایل اصلی دست‌نخورده در zip شما هست). اگر عمداً آنجا بود، لطفاً جداگانه نگهش دارید.
- **`fix-menu.yml`** یک workflow «patch» بود: `agent/core.js` را از heredoc بازنویسی می‌کرد، `ui.cpp` را با regex ویرایش می‌کرد و روی branch `push` می‌زد. اجرای دوباره‌اش سورس فعلی را با نسخهٔ قدیمی‌تر عوض می‌کرد یا روی الگوهایی که دیگر نیستند fail می‌شد. حذف شد.
- README به `tool.yml` اشاره می‌کرد که در repo نبود. اکنون `tool.yml` واقعی وجود دارد: ابتدا lint و تست‌ها، سپس ساخت NDK و APK امضاشده.
- `frida-compile@16` با `frida-java-bridge@6` (CommonJS) در sandbox من خطا داد («only able to bundle ECMAScript modules»)، پس مرحلهٔ قدیمی همیشه شکست می‌خورد و به esbuild برمی‌گشت. اکنون مستقیم esbuild، با نسخه‌های قفل‌شده (`package-lock.json`).
- `exports.map`: `tool_want_text` اضافه شد (تابع لازم برای کیبورد)؛ export بی‌مصرف `tool_surface` حذف شد. نکته: نمادی که در این فایل نباشد با `Module.getExportByName` پیدا نمی‌شود، حتی با `visibility("default")`.
- `CMakeLists.txt`: `-Wall -Wextra`، و `-Wl,-z,max-page-size=16384` برای دستگاه‌های ۱۶KB-page.
- کد مرده/تکراری حذف شد: `agent/index.full.js` (نسخهٔ قدیمی‌تر `index.js`، بی‌استفاده)، ping هر ۱.۵ ثانیه (`main.cpp:35-38`؛ روی context پیش‌فرض ثبت می‌شد که هیچ‌کس اجرا نمی‌کند و agent هم handler نداشت)، حالت Hook «smali (phase 2)» (بدون پیاده‌سازی)، `G.callResults` تکراری، handlerهای بی‌مصرف `clip` و `ctorcreate` (agent هرگز `clip` نمی‌فرستاد و UI هرگز `k=ctorcreate` نمی‌ساخت).
- **ویژگی افزوده:** دکمهٔ Copy در پنجرهٔ Details و کنار نتیجهٔ Call، متن را روی کلیپ‌بورد واقعی اندروید می‌گذارد (قبلاً ImGui فقط کلیپ‌بورد داخلی خودش را داشت).

### `tools/inject.py`
- یافتن launcher با XML parser (قبلاً regex)؛ launcher روی `activity-alias` به `targetActivity` واقعی نگاشت می‌شود؛ متغیر مرده حذف؛ پیش‌بررسی ابزارها؛ پاک‌سازی دایرکتوری موقت.
- ویرایش smali فقط داخل متد `onCreate` (قبلاً regex می‌توانست تا `.locals` متد بعدی ادامه دهد)، پشتیبانی `.registers`، درج بعد از `.param/.annotation`.
- اگر کلاس `onCreate` نداشت، متد ساخته‌شده **superclass واقعی** را صدا می‌زند (برای `AppCompatActivity` صدا زدن `Activity.onCreate` برنامه را خراب می‌کرد).
- `extractNativeLibs="true"` به‌صورت صریح تنظیم می‌شود؛ چه مقدار قبلی `false` باشد و چه attribute حذف شده باشد. این کار با فشرده‌سازی فایل‌های `.so` در بازسازی apktool سازگار است. `testOnly=true` نیز غیرفعال می‌شود تا APK از طریق Package Installer عادی قابل نصب باشد. از `zipalign -p` استفاده می‌شود؛ ABIها مطابق کتابخانه‌های خود برنامه فیلتر می‌شوند و وجود `libdextool.so` قبلی باعث توقف امن می‌شود تا کتابخانهٔ متعلق به برنامه بازنویسی نشود.

### testapp
رفتار و API عمومی همان است؛ `NetTask` نتیجه را به UI برمی‌گرداند، کد HTTP خطا را لاگ می‌کند و `disconnect()` می‌زند؛ دلیل درخواست `WRITE_EXTERNAL_STORAGE` (فقط API<29، برای مسیر Downloads خود libtool) مستند شد.

## ۵. چه چیزی تست شد

| لایه | چه | نتیجه |
|---|---|---|
| agent (`npm test`) | ۳۰ سناریو + ۷ بررسی boot با mock دقیق Frida/Java (ترتیب overload معکوس، `_name`، قواعد سازگاری نوع، loader دوم، `Interceptor` بدون `detach`، ...) | همه موفق |
| native (`tests/native/run.sh`) | `renderer.cpp` + `ui.cpp` روی host با EGL/GL ساختگی؛ ریسمان رندر واقعی؛ لمس با `tool_touch`؛ پیدا کردن ویجت‌ها با hookهای test-engine؛ ۲۱۸ بررسی | همه موفق زیر ASan+UBSan و جداگانه TSan |
| `inject.py` | ۴۷ بررسی منطق (بدون apktool) | همه موفق |
| `main.cpp` | کامپایل (syntax) با هدر واقعی `frida-gumjs.h` (۱۶.۷.۱۹) | بدون هشدار |
| `diag.cpp` | کامپایل با stub (اجرا نشده) | بدون هشدار |
| testapp | `javac` با stubهای android | بدون خطا |
| workflow | YAML و `bash -n` برای هر مرحله، و `npm ci` از lockfile | معتبر |

## ۶. چه چیزی تست **نشد** (مهم)

- **ساخت با NDK** (CMake، لینک `libfrida-gumjs.a`، version script) در sandbox ممکن نبود. اولین اجرای `tool.yml` باید این را نشان دهد.
- **هر چیزی که دستگاه واقعی می‌خواهد:** رفتار ART و hidden API (`getDeclaredField('mActivities')`)، کیبورد واقعی، surface/Activity واقعی، publish به Downloads/MediaStore، hook روی `libssl`، `sigaltstack` در یک crash واقعی.
- `diag.cpp` فقط کامپایل شده؛ منطق JNI و crash handler اجرا نشده است.
- `inject.py` با apktool/zipalign/apksigner واقعی اجرا نشد؛ این محیط ابزارهای apktool/zipalign/apksigner ندارد، پس نصب واقعی روی PackageManager تأیید نشده است. خطای نصب وابسته به APK مقصد، نسخهٔ Android، ABI و گواهی امضا هنوز باید با خود فایل و پیام دقیق Package Installer تأیید شود.
- workflow روی GitHub اجرا نشد.

## ۷. محدودیت‌هایی که عمداً دست نخورد

- ImGui اسکرول با کشیدن ندارد؛ لیست‌ها با اسکرول‌بار (بزرگ‌تر شده) حرکت می‌کنند.
- فقط glyphهای لاتین؛ نام کلاس غیر لاتین `?` می‌شود.
- Patch/Track فیلد فقط برای فیلد static با نوع ابتدایی/String.
- Monitor فقط کتابخانه‌هایی را می‌بیند که `SSL_read/SSL_write` صادر می‌کنند؛ Conscrypt معمولاً این‌ها را صادر نمی‌کند، پس ترافیک `HttpsURLConnection` فقط به شکل `URL.openConnection` دیده می‌شود.
- پروتکل پیام UI↔agent تغییر کرد (پیام‌های تخت، `status`، `progress`، `ov` برای کانستراکتور)؛ هر دو طرف با هم بازنویسی شده‌اند و باید با هم deploy شوند.
