// ASP.NET Core 10 MVC｜登入會員 + 可選匿名九階段申請｜資安全域基準
// 適用：net10.0、Windows/IIS、同源 Razor + jQuery、Step1～Step9、內部 SOAP。
// 重要：本檔不包含實際九階段商業規則、資料庫交易或 WCF/ASMX 的代理類別。
// 所有未宣告的 MVC Action 預設拒絕；登入及流程必須接入公司真正的服務。
// 適用自有帳號/既有 SOAP 驗證來源的 Cookie Authentication，不是完整 ASP.NET Core Identity。
// 本檔不提供假帳號、假密碼、模擬核身或可通過驗證的佔位服務。
// 重要：請使用現有 MVC 專案的 Microsoft.NET.Sdk.Web、TargetFramework=net10.0。
// 既有 ApplicationSecurity 類別若已拆成獨立檔案，請整合而非重複宣告。
// 正式部署前請依文末設定範例、IIS/WAF/防火牆及公司資安政策完成整合驗證。
// 本檔只提供 Program.cs 全域設定與服務契約，尚未與實際專案編譯或進行資安掃描。

using System; // 基本型別、時間與例外。
using System.ComponentModel.DataAnnotations; // 組態欄位範圍驗證。
using System.IO; // 檔案路徑與金鑰目錄。
using System.Linq; // 集合轉換與驗證。
using System.Threading; // 取消權杖。
using System.Threading.Tasks; // 非同步 Task 與 ValueTask。
using System.Globalization; // 固定文化格式的數字轉換。
using System.Net; // IP 位址處理。
using System.Text.Json; // JSON 安全序列化設定。
using System.Threading.RateLimiting; // 限流分區與固定視窗。
using Microsoft.AspNetCore.Builder; // WebApplication 與 Middleware。
using Microsoft.AspNetCore.DataProtection; // Cookie/Token 加密與金鑰管理。
using Microsoft.AspNetCore.Hosting; // Web Server/IIS 主機設定。
using Microsoft.AspNetCore.Http; // HTTP Context、Cookie 與狀態碼。
using Microsoft.AspNetCore.Http.Features; // Form 資源限制。
using Microsoft.AspNetCore.Http.Timeouts; // 請求逾時政策。
using Microsoft.AspNetCore.HttpOverrides; // 可信任代理轉送標頭。
using Microsoft.AspNetCore.Mvc; // MVC 與 CSRF Filter。
using Microsoft.AspNetCore.Mvc.Filters; // MVC Resource Filter。
using Microsoft.AspNetCore.RateLimiting; // ASP.NET Core Rate Limiter。
using Microsoft.Extensions.Configuration; // 讀取 appsettings 與環境組態。
using Microsoft.Extensions.DependencyInjection; // DI 服務註冊及取得。
using Microsoft.Extensions.Hosting; // 判斷執行環境。
using Microsoft.Extensions.Logging; // 日誌等級與安全事件。
using Microsoft.AspNetCore.Authentication; // SignInAsync、SignOutAsync 與身分驗證擴充方法。
using Microsoft.AspNetCore.Authentication.Cookies; // Cookie Authentication 與驗證事件。
using Microsoft.AspNetCore.Authorization; // 預設授權政策、角色及 AllowAnonymous Metadata。
using System.Security.Claims; // 使用者身分 Claims 與 ClaimsPrincipal。
using System.Security.Cryptography; // 安全的登入識別碼亂數來源。
using ApplicationSecurity; // 本檔下方定義的安全元件。

// ==========================================================
// 01. 建立 Builder、區分 Debug 與執行環境
// ==========================================================
var builder = WebApplication.CreateBuilder(args); // 載入組態、DI、Logging、Web Server。

bool relaxedDevelopment = false; // 預設使用嚴格政策，包括未定義 DEBUG 的版本。
#if DEBUG // 只有 Debug 編譯會包含下一行開發環境判斷。
relaxedDevelopment = builder.Environment.IsDevelopment(); // 只有 Debug + Development 才放寬。
#endif // 結束 Debug 專用條件編譯。

int sessionMinutes = relaxedDevelopment ? 120 : 30; // Session 閒置上限，非登入期限或絕對流程期限。
int loginIdleMinutes = 15; // 登入票證滑動有效期；精確閒置期限仍由伺服器登入紀錄驗證。
int loginMaxMinutes = 120; // 從初次登入起算，不會隨滑動更新延長。
int loginPerIp = 5; // 每 IP 每分鐘登入 POST 額度；開發環境也保留。
int resetPerIp = 3; // 每 IP 每分鐘要求重設密碼的額度。
int otpSendPerIp = 3; // 每 IP 每分鐘發送 OTP 的額度。
int otpVerifyPerIp = 5; // 每 IP 每分鐘驗證 OTP 的額度。
// 上述登入/OTP 數值為建議起始值，不是法定標準；共用 NAT 與實際業務需調校。
int globalPerIp = relaxedDevelopment ? 1000 : 120; // 每 IP 每分鐘請求額度。
int startPerIp = relaxedDevelopment ? 100 : 5; // 開始申請每 IP 每分鐘額度。
int submitPerIp = relaxedDevelopment ? 100 : 3; // 最終送件每 IP 每分鐘額度。
int concurrentRequests = relaxedDevelopment ? 128 : 64; // 每個程序全域並行請求上限。
long maxRequestSize = (relaxedDevelopment ? 50L : 10L) * 1024 * 1024; // 整體 Request Body 上限（Bytes）。
int requestTimeoutSeconds = relaxedDevelopment ? 120 : 30; // 一般請求逾時秒數。
int submitTimeoutSeconds = relaxedDevelopment ? 180 : 60; // 最終送件逾時秒數。
// 以上均為初始試行數值，請根據真實流量、附件大小與 SOAP SLA 調整。

// ==========================================================
// 02. Host Filtering
// ==========================================================
var allowedHosts = builder.Configuration["AllowedHosts"]; // 讀取允許的 Host 名稱。
if (relaxedDevelopment && (string.IsNullOrWhiteSpace(allowedHosts) || allowedHosts == "*")) // 若為本機開發且尚未限制 Host，使用安全的本機預設清單。
{ // 開始此程式區塊。
    builder.Configuration["AllowedHosts"] = "localhost;127.0.0.1;[::1]"; // 本機預設允許清單。
} // 結束此程式區塊。
else if (!relaxedDevelopment && // 非本機放寬開發模式時，一律執行嚴格 Host 驗證。
         (string.IsNullOrWhiteSpace(allowedHosts) || allowedHosts.Contains('*') || // 拒絕空白 Host 或萬用字元。
          allowedHosts.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length == 0)) // 拒絕只有分號或空白的無效清單。
{ // 開始此程式區塊。
    throw new InvalidOperationException("非開發環境必須設定明確的 AllowedHosts。"); // 避免正式環境過度開放。
} // 結束此程式區塊。
// Windows IIS Site Binding 也必須限制主機名稱；Host Filtering 不等於防火牆。

// ==========================================================
// 03. Forwarded Headers（僅有已確認的 WAF/Reverse Proxy 時）
// ==========================================================
var trustedProxyStrings = builder.Configuration // 從網站組態取得可信任代理伺服器清單。
    .GetSection("Security:TrustedProxies").Get<string[]>() ?? Array.Empty<string>(); // 預設不增加自訂代理信任。

if (trustedProxyStrings.Length > 0) // 僅當確實有設定可信代理時註冊自訂轉送規則。
{ // 開始此程式區塊。
    var trustedProxies = trustedProxyStrings.Select(IPAddress.Parse).ToArray(); // 不合法 IP 直接在啟動時失敗。

    builder.Services.Configure<ForwardedHeadersOptions>(options => // 以 DI 設定 ASP.NET Core 的 Forwarded Headers 政策。
    { // 開始此程式區塊。
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | // 只讀取代理傳來的來源 IP 標頭，下一行再加入原始協定。
                                   ForwardedHeaders.XForwardedProto; // 只取原始 IP 與協定，不接收轉送 Host。
        options.KnownIPNetworks.Clear(); // .NET 10 改用 KnownIPNetworks；清除預設網段後加入精確代理。
        options.KnownProxies.Clear(); // 不可以清空後不新增任何信任清單。
        foreach (var proxy in trustedProxies) // 依序加入每個已驗證的可信代理 IP。
        { // 開始此程式區塊。
            options.KnownProxies.Add(proxy); // 只信任設定檔指定的真實代理 IP。
        } // 結束此程式區塊。
        options.ForwardLimit = 1; // 假定僅有一層代理；多層拓撲需另行配置。
    }); // 結束此設定或回呼區塊。
} // 結束此程式區塊。
// IIS Out-of-Process 本身有整合轉送機制；不要盲目重複處理。
// 代理須覆寫/清理外部傳入的轉送標頭，IIS Origin 也應禁止被外部繞過直連。

// ==========================================================
// 04. MVC、全域 CSRF、輸入與驗證限制
// ==========================================================
builder.Services.AddScoped<WorkflowGuardFilter>(); // 全域流程及登入 Action 守門 Resource Filter（本檔下方定義）。
builder.Services.AddScoped<IWorkflowAccessValidator, DenyWorkflowAccessValidator>(); // TODO：換成真正的流程服務 Adapter；預設拒絕。

builder.Services.AddControllersWithViews(options => // 註冊 MVC Controller 與 Razor View 服務。
{ // 開始此程式區塊。
    options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()); // 自動驗證 POST 等非安全 HTTP Method。
    options.Filters.AddService<WorkflowGuardFilter>(); // 所有 MVC Action 仍須明確標記公開、流程或已登入業務用途。
    options.MaxModelBindingCollectionSize = 256; // 限制複雜集合的 Model Binding 元素數量。
    options.MaxModelBindingRecursionDepth = 16; // 限制繫結物件深度。
    options.MaxValidationDepth = 16; // 限制驗證物件圖深度。
    options.MaxModelValidationErrors = 50; // 最多記錄的 ModelState 錯誤數量。
    options.AllowEmptyInputInBodyModelBinding = false; // 不把空白 Body 視為有效輸入。
}) // 結束此設定或回呼區塊。
.AddJsonOptions(options => // 設定 MVC JSON Input/Output Formatter 的安全限制。
{ // 開始此程式區塊。
    options.JsonSerializerOptions.MaxDepth = 16; // 限制 JSON 巢狀深度。
    options.JsonSerializerOptions.AllowTrailingCommas = false; // 不接受尾端多餘逗號。
    options.JsonSerializerOptions.ReadCommentHandling = JsonCommentHandling.Disallow; // 不接受 JSON 註解。
    options.AllowInputFormatterExceptionMessages = false; // 避免解析例外詳細訊息進入 ModelState。
    // 保留 System.Text.Json 安全預設 Encoder，避免使用 UnsafeRelaxedJsonEscaping。
}) // 結束此設定或回呼區塊。
.AddSessionStateTempDataProvider(); // 短暫提示訊息也使用伺服器 Session；不要用 TempData 累積完整申請資料。

// ==========================================================
// 05. Anti-Forgery Cookie 設定
// ==========================================================
builder.Services.AddAntiforgery(options => // 註冊 Anti-Forgery 防偽權杖服務。
{ // 開始此程式區塊。
    options.HeaderName = "X-CSRF-TOKEN"; // AJAX/Fetch 使用此 Header 傳送 Request Token。
    options.Cookie.Name = "__Host-Application-CSRF"; // Host-only 安全前綴；需 Secure、Path=/、不設 Domain。
    options.Cookie.HttpOnly = true; // 禁止 JavaScript 直接讀取 Cookie。
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // 所有環境均只允許 HTTPS。
    options.Cookie.SameSite = SameSiteMode.Strict; // 完全同源申請網站適用；跨站驗證回跳須重評估。
    options.Cookie.Path = "/"; // __Host- 前綴必備。
    options.Cookie.Domain = null; // 不允許跨子網域共享此 Cookie。
}); // 結束此設定或回呼區塊。
// Razor POST Form 使用 Tag Helper 自動產生 Token，或 @Html.AntiForgeryToken()。
// AJAX 從表單隱藏欄位取 Request Token，而非從 HttpOnly Cookie 取。
// GET 不得建立、修改、刪除或送件；CSRF Token 不代表已完成任何 Step。

// ==========================================================
// 06. Session（只作暫存/流程持有資格，不作登入憑證）
// ==========================================================
if (!relaxedDevelopment && // 正式/測試環境要求確認 Session 的部署模式。
    !builder.Configuration.GetValue<bool>("Security:SingleInstanceSession")) // 若未確認單 Worker 的記憶體 Session 架構，即視為設定錯誤。
{ // 開始此程式區塊。
    throw new InvalidOperationException( // 以例外阻止錯誤的 Session 部署啟動。
        "請確認單一 IIS Worker 的 Session 部署，或改用 Redis/SQL Server 的 IDistributedCache 並移除此檢查。"); // 避免誤將 Memory Cache 當成多機共用。
} // 結束此程式區塊。

builder.Services.AddDistributedMemoryCache(); // 僅適用單一程序；IIS 回收可能遺失 Session。
// 多機/多 Worker：改用 AddStackExchangeRedisCache 或 AddDistributedSqlServerCache（需套件、正式連線設定）。
builder.Services.AddSession(options => // 設定伺服器端 Session 及其識別 Cookie。
{ // 開始此程式區塊。
    options.IdleTimeout = TimeSpan.FromMinutes(sessionMinutes); // 控制 Server Session 閒置時間。
    options.IOTimeout = TimeSpan.FromSeconds(10); // 限制 Session 儲存載入/提交的 I/O 等待時間。
    options.Cookie.Name = "__Host-Application-Session"; // Session Cookie 僅包含受保護的識別資訊。
    options.Cookie.HttpOnly = true; // 禁止 JavaScript 讀取。
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // 所有環境只允許 HTTPS。
    options.Cookie.SameSite = SameSiteMode.Strict; // 降低跨站攜帶 Session 的風險。
    options.Cookie.Path = "/"; // __Host- 必備。
    options.Cookie.Domain = null; // 不跨子網域。
    options.Cookie.IsEssential = true; // 申請流程必需 Cookie；不是個資/隱私權同意的替代。
}); // 結束此設定或回呼區塊。
builder.Services.AddHttpContextAccessor(); // 供 Request Scope 的 Service/Filter 取得 HttpContext。
// Session 只保存 ApplicationId 與伺服器產生的 OwnerToken；完整資料優先放 DB/Redis。
// Session 為非鎖定，不能只靠 Session CurrentStep 實現並行控制或防重複送件。
// 不可只憑 Session["UserId"] 認定已登入；Authentication Ticket 與登入紀錄才是權威。
// Session 存活期限和登入票證存活期限是兩套機制，登入成功/登出時需隔離舊 Session。

// ==========================================================
// 07. HTTPS 與 HSTS
// ==========================================================
builder.Services.AddHttpsRedirection(options => // 設定 HTTP 轉址至 HTTPS 的規則。
{ // 開始此程式區塊。
    options.RedirectStatusCode = StatusCodes.Status308PermanentRedirect; // 保留 HTTP Method 的永久轉址。
    if (!relaxedDevelopment && !builder.Environment.IsDevelopment()) // 正式部署時才強制指定 HTTPS 連接埠。
    { // 開始此程式區塊。
        options.HttpsPort = 443; // IIS 正式站假設 HTTPS 443；本機由 launchSettings 等判斷。
    } // 結束此程式區塊。
}); // 結束此設定或回呼區塊。
builder.Services.AddHsts(options => // 註冊 HSTS 瀏覽器 HTTPS 強制使用政策。
{ // 開始此程式區塊。
    options.MaxAge = TimeSpan.FromDays(365); // 正式政策：瀏覽器記住 HTTPS 一年。
    options.IncludeSubDomains = false; // 確認全部子網域支援 HTTPS 才考慮啟用。
    options.Preload = false; // 不自動加入 preload list。
}); // 結束此設定或回呼區塊。
// HTTPS 轉址不能保護已透過 HTTP 傳送的個資。TLS 憑證、協定及站台 Binding 必須在 IIS/WAF 設定。

// ==========================================================
// 07A. [新增] Cookie Authentication：身分驗證、Cookie 與登入票證生命週期
// ==========================================================
builder.Services.AddScoped<ILoginSessionValidator, DenyLoginSessionValidator>(); // TODO：更換為公司 DB/Redis 登入狀態驗證服務；未接入一律拒絕。
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme) // 設定預設身分驗證、Challenge 及 SignIn/SignOut 方式為 Cookie。
    .AddCookie(options => // 設定伺服器所簽發的 Authentication Ticket 與瀏覽器 Cookie。
    { // 開始設定登入 Cookie。
        options.Cookie.Name = "__Host-Application-Auth"; // __Host- 安全前綴；此名稱須和同一 Host 的其他應用程式區隔。
        options.Cookie.HttpOnly = true; // 禁止 JavaScript 直接讀取登入 Cookie；不能取代 XSS 防護。
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always; // 所有環境只透過 HTTPS 傳輸。
        options.Cookie.SameSite = SameSiteMode.Strict; // 同源 MVC 設計；外部 SSO/跨站回跳必須另行評估。
        options.Cookie.Path = "/"; // __Host- 必須使用根路徑。
        options.Cookie.Domain = null; // Host-only，不可跨子網域共用。
        options.Cookie.IsEssential = true; // 登入必要 Cookie；不代表免除隱私權告知義務。
        options.LoginPath = "/Account/Login"; // 一般未登入 MVC 網頁的 Challenge 導向。
        options.AccessDeniedPath = "/Account/AccessDenied"; // 已登入但授權失敗的網頁導向。
        options.ReturnUrlParameter = "returnUrl"; // 登入後導回參數；Controller 必須使用 Url.IsLocalUrl/LocalRedirect 驗證。
        options.ExpireTimeSpan = TimeSpan.FromMinutes(loginIdleMinutes); // 加密票證的滑動有效期間，不等於精確閒置計時。
        options.SlidingExpiration = true; // 票證超過半個有效期間時，框架可在符合條件的請求中續期。
        options.Events.OnSigningIn = context => // 在伺服器核發新登入票證前統一執行 Cookie 安全政策。
        { // 開始核發前設定。
            context.Properties.IsPersistent = false; // 強制使用瀏覽器工作階段 Cookie，不允許 Remember Me。
            return Task.CompletedTask; // 完成 Cookie 核發前設定。
        }; // 結束 OnSigningIn 設定。
        options.Events.OnValidatePrincipal = async context => // 每次 Cookie 身分驗證時驗證票證與伺服器權威登入紀錄。
        { // 開始驗證已解密且完整性檢查通過的 Authentication Ticket。
            var principal = context.Principal; // 取得 Cookie Handler 驗證後的 ClaimsPrincipal。
            string? userId = principal?.FindFirstValue(ClaimTypes.NameIdentifier); // 必須是伺服器驗證後取得的穩定使用者識別碼。
            string? loginSessionId = principal?.FindFirstValue(LoginSecurityClaims.SessionId); // 唯一伺服器登入識別碼。
            string? loginTime = principal?.FindFirstValue(LoginSecurityClaims.LoginTime); // 初次登入時寫入的 UTC Unix 秒數，不可在續期時重設。
            string? securityVersion = principal?.FindFirstValue(LoginSecurityClaims.SecurityVersion); // 伺服器帳號/權限安全版本。
            var now = DateTimeOffset.UtcNow; // 以伺服器 UTC 時間為準，不相信前端時鐘。
            long nowSeconds = now.ToUnixTimeSeconds(); // 轉成 Unix 秒數，以固定起點檢查絕對期限。
            bool valid = principal?.Identity?.IsAuthenticated == true && // 必須為身分已驗證的 Principal。
                         !string.IsNullOrWhiteSpace(userId) && // 帳號識別碼不可空白。
                         LoginSecurityClaims.IsValidSessionId(loginSessionId) && // 登入識別碼須符合本檔 256-bit 亂數格式。
                         !string.IsNullOrWhiteSpace(securityVersion) && // 必須具有伺服器認證的安全版本。
                         long.TryParse(loginTime, NumberStyles.None, CultureInfo.InvariantCulture, out long issuedAt) && // 安全解析原始登入時間。
                         issuedAt > 0 && issuedAt <= nowSeconds && // 拒絕無效或未來時間。
                         nowSeconds - issuedAt < loginMaxMinutes * 60L; // 即使 SlidingExpiration 一直延長，也不得超過絕對期限。
            if (valid) // 先通過本地票證檢查，再查權威登入狀態。
            { // 開始登入紀錄與帳號狀態檢查。
                var validator = context.HttpContext.RequestServices.GetRequiredService<ILoginSessionValidator>(); // 從本次 Request 的 Scoped DI 取得服務。
                valid = await validator.ValidateAsync(context.HttpContext, userId!, loginSessionId!, securityVersion!, now, // 以受保護的 Claims 查詢伺服器登入紀錄。
                    TimeSpan.FromMinutes(loginIdleMinutes), TimeSpan.FromMinutes(loginMaxMinutes), // 交由服務執行精確閒置與絕對期限驗證。
                    context.HttpContext.RequestAborted); // 讓 DB/Redis I/O 可接收取消訊號。
            } // 結束伺服器登入狀態檢查。
            if (!valid) // 票證缺欄位、已逾期、撤銷、停權或安全版本不符。
            { // 開始失效處理。
                context.RejectPrincipal(); // 拒絕當前 Principal；後續不能以此身分授權。
                await context.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme); // 要求瀏覽器刪除失效登入 Cookie。
            } // 結束失效處理；伺服器端紀錄撤銷仍由正式登入服務負責。
        }; // 完成 Cookie 驗證事件設定。
        // 不覆寫預設 Redirect 事件：.NET 10 對已辨識的 API 和 XHR 回 401/403；一般 MVC 網頁維持導向。
        // 受 Cookie Handler 滑動效期限制，有效請求不一定每次續期；伺服器精確閒置規則仍必須實作。
        // 不啟用 Remember Me；OnSigningIn 強制設為非持久 Cookie，登入 Action 也應明確設定 IsPersistent=false。
        // 不寫入密碼、身分證、手機、完整帳號資料至 Claims；僅保留必要識別及授權資料。
        // Cookie Authentication 不負責驗證帳密、帳號鎖定、MFA 或伺服器登入紀錄；均須正式服務落實。
    }); // 完成 Cookie Authentication 註冊。

// ==========================================================
// 07B. [新增] Authorization：預設拒絕匿名、角色與權限政策
// ==========================================================
builder.Services.AddAuthorization(options => // 設定 MVC Endpoint 的授權規則。
{ // 開始定義授權政策。
    var authenticatedOnly = new AuthorizationPolicyBuilder(CookieAuthenticationDefaults.AuthenticationScheme) // 明確採用 Cookie 驗證。
        .RequireAuthenticatedUser() // 必須具有有效且已驗證的使用者身分。
        .Build(); // 建立共用授權政策。
    options.DefaultPolicy = authenticatedOnly; // 沒有額外條件的 [Authorize] 使用此政策。
    options.FallbackPolicy = authenticatedOnly; // 沒有授權 Metadata 的 Endpoint 預設要求登入。
    options.AddPolicy("AdminOnly", policy => policy.RequireAuthenticatedUser().RequireRole("Admin")); // 只有 Admin 角色可通過。
    options.AddPolicy("ManagerOnly", policy => policy.RequireAuthenticatedUser().RequireRole("Manager", "Admin")); // Manager 或 Admin 任一角色。
    options.AddPolicy("MemberOnly", policy => policy.RequireAuthenticatedUser().RequireRole("Member")); // 只有 Member 角色可通過。
    options.AddPolicy("CanApprove", policy => policy.RequireAuthenticatedUser().RequireClaim("Permission", "Approve")); // 需有伺服器核發的審核權限。
}); // 完成 Authorization 註冊。
// 角色名稱、Permission 與政策為範例，正式應依公司權限矩陣改名與對應；不可由前端指定。
// [AllowAnonymous] 會略過 Endpoint 授權；只放在明確公開的 Action，而不是整個混合用途 Controller。
// 即使角色通過，仍須逐筆驗證資源所有權及操作資格（IDOR、資料範圍、交易權限）。

// ==========================================================
// 08. Rate Limiting：全域 IP + 全域並行 + 具名 Policy
// ==========================================================
builder.Services.AddRateLimiter(options => // 註冊全域與操作專屬 Rate Limiter。
{ // 開始此程式區塊。
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests; // 超過額度回傳 429。
    options.OnRejected = (context, _) => // 設定限流拒絕回應處理程序；忽略未使用的取消權杖。
    { // 開始此程式區塊。
        if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter)) // 檢查限流器是否提供可重試的等待時間。
        { // 開始此程式區塊。
            context.HttpContext.Response.Headers["Retry-After"] = // 設定 HTTP Retry-After Header，讓客戶端知道等待時間。
                Math.Max(1, (int)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture); // 如有可用資訊，告知等待秒數。
        } // 結束此程式區塊。
        context.HttpContext.Response.Headers["Cache-Control"] = "no-store"; // 不快取拒絕回應。
        return ValueTask.CompletedTask; // 不回傳任何敏感資料。
    }; // 結束此設定或回呼區塊。

    var perIpLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context => // 建立以來源 IP 為分區的限流器。
        IpFixedWindow(context, globalPerIp)); // 每個來源 IP 的固定視窗。

    var globalConcurrencyLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context => // 建立全域並行請求限制器。
        RateLimitPartition.GetConcurrencyLimiter("all-requests", partitionKey => new ConcurrencyLimiterOptions // 使用固定全域分區鍵建立單一程序的並行限制設定。
        { // 開始此程式區塊。
            PermitLimit = concurrentRequests, // 全程序同時間執行 Request 的上限。
            QueueLimit = 0, // 不排隊，以免積壓耗盡資源。
            QueueProcessingOrder = QueueProcessingOrder.OldestFirst // 若未來允許排隊，先到先處理。
        })); // 結束此設定或回呼區塊。

    options.GlobalLimiter = PartitionedRateLimiter.CreateChained( // 將 IP 與並行限制串聯，兩者都必須通過。
        perIpLimiter, globalConcurrencyLimiter); // 兩種限制均必須通過。

    options.AddPolicy("StartApplication", context => // 新增開始申請專屬的具名限流政策。
        IpFixedWindow(context, startPerIp)); // Step1 POST：需在 Action 使用 EnableRateLimiting。
    options.AddPolicy("SubmitApplication", context => // 新增最終送件專屬的具名限流政策。
        IpFixedWindow(context, submitPerIp)); // Step9 POST：需在 Action 使用 EnableRateLimiting。
    options.AddPolicy("Login", context => IpFixedWindow(context, loginPerIp)); // 登入 POST：加上 [EnableRateLimiting("Login")]。
    options.AddPolicy("ForgotPassword", context => IpFixedWindow(context, resetPerIp)); // 重設密碼申請 POST 額度。
    options.AddPolicy("SendOTP", context => IpFixedWindow(context, otpSendPerIp)); // 發送 OTP POST 額度。
    options.AddPolicy("VerifyOTP", context => IpFixedWindow(context, otpVerifyPerIp)); // 驗證 OTP POST 額度。
}); // 結束此設定或回呼區塊。
// 登入 Service 還要原子計算每帳號的失敗次數（例如連續 5 次暫時鎖定 15 分鐘）。
// 避免硬鎖定造成阻斷服務；配合風險監控、漸進延遲與安全解鎖機制。
// OTP 須具有一次性、有效期、錯誤上限、發送冷卻時間與帳號/挑戰綁定，不能只用 IP 限流。
// 此處 IP 限制按程序計數，無法防止分散式 Bot；多機需 WAF 或分散式額度。
// 不可相信前端自行提供的 IP Header；共用 NAT 可能使多位使用者共享額度。
// SOAP Adapter 仍宜有獨立並行上限、固定端點、逾時、監控；本項不是 SOAP 服務專屬限流。

// ==========================================================
// 09. Kestrel、IIS、Form 請求資源限制
// ==========================================================
builder.WebHost.ConfigureKestrel(options => // 設定 Kestrel Web Server 安全資源上限。
{ // 開始此程式區塊。
    options.AddServerHeader = false; // 僅移除 Kestrel Server Header；IIS/WAF 須另外設定。
    options.AllowSynchronousIO = false; // 避免不必要的同步 HTTP I/O。
    options.Limits.MaxRequestBodySize = maxRequestSize; // Request Body 總大小。
    options.Limits.MaxRequestHeadersTotalSize = 16 * 1024; // Header 總大小 16 KiB。
    options.Limits.MaxRequestHeaderCount = 50; // Header 數量上限。
    options.Limits.MaxRequestLineSize = 4 * 1024; // Request Line 大小上限。
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(30); // 接收 Header 等待時間。
    options.Limits.KeepAliveTimeout = TimeSpan.FromMinutes(2); // 閒置連線等待時間，非 Action 執行逾時。
}); // 結束此設定或回呼區塊。
builder.Services.Configure<IISServerOptions>(options => // 設定 IIS In-Process 伺服器適用的資源上限。
{ // 開始此程式區塊。
    options.MaxRequestBodySize = maxRequestSize; // IIS In-Process ASP.NET Core Body 上限。
    options.AllowSynchronousIO = false; // 不允許同步 HTTP I/O。
}); // 結束此設定或回呼區塊。
builder.Services.Configure<FormOptions>(options => // 設定表單與 Multipart 解析資源上限。
{ // 開始此程式區塊。
    options.MultipartBodyLengthLimit = maxRequestSize; // 各 Multipart Body 大小上限。
    options.ValueCountLimit = 256; // 表單 Value 數量上限。
    options.KeyLengthLimit = 256; // URL-encoded 欄位 Key 長度上限。
    options.ValueLengthLimit = 64 * 1024; // URL-encoded 欄位 Value 長度上限。
    options.MultipartHeadersCountLimit = 16; // 每個 Multipart 區段 Header 數量。
    options.MultipartHeadersLengthLimit = 8 * 1024; // 每個 Multipart 區段 Header 長度。
    options.MultipartBoundaryLengthLimit = 128; // Multipart Boundary 長度。
}); // 結束此設定或回呼區塊。
// IIS/HTTP.sys/WAF 的限制不由 Kestrel 設定取代；web.config 的 Request Filtering 務必同步。
// 附件必須另檢查內容、副檔名、惡意程式、實際大小、路徑與資料存取權限。

// ==========================================================
// 10. Request Timeout（與 Header Timeout 不同）
// ==========================================================
builder.Services.AddRequestTimeouts(options => // 註冊 HTTP Request Timeout 政策。
{ // 開始此程式區塊。
    options.DefaultPolicy = new RequestTimeoutPolicy // 建立所有未指定其他政策的請求預設逾時。
    { // 開始此程式區塊。
        Timeout = TimeSpan.FromSeconds(requestTimeoutSeconds), // 一般 MVC 請求執行時間。
        TimeoutStatusCode = StatusCodes.Status504GatewayTimeout // 逾時未處理時回傳 504。
    }; // 結束此設定或回呼區塊。
    options.AddPolicy("SubmitApplication", new RequestTimeoutPolicy // 建立最終送件專屬的較長逾時政策。
    { // 開始此程式區塊。
        Timeout = TimeSpan.FromSeconds(submitTimeoutSeconds), // Step9 送件較長等待。
        TimeoutStatusCode = StatusCodes.Status504GatewayTimeout // 逾時且未自行處理時，以 HTTP 504 回應。
    }); // 結束此設定或回呼區塊。
}); // 結束此設定或回呼區塊。
// Step9 POST 使用 [RequestTimeout("SubmitApplication")]。
// 此 Timeout 發出 RequestAborted 取消訊號；不是強制終止任意同步工作。
// 資料庫/非同步 I/O 應接收 CancellationToken；WCF/ASMX 要自己設定 Binding/Client 逾時。
// 接收 504 不代表後端未處理成功，不可盲目重試最終送件；須查詢 SubmissionId。

// ==========================================================
// 11. Data Protection（CSRF、Session 識別資訊及 Authentication Ticket）
// ==========================================================
string? applicationName = builder.Configuration["Security:ApplicationName"]; // 每個應用程式的固定且唯一名稱。
if (!relaxedDevelopment && string.IsNullOrWhiteSpace(applicationName)) // 嚴格環境必須提供明確的 Data Protection 應用程式名稱。
{ // 開始此程式區塊。
    throw new InvalidOperationException("非開發環境必須設定 Security:ApplicationName。"); // 避免不同應用程式共用識別。
} // 結束此程式區塊。

var dataProtection = builder.Services.AddDataProtection() // 註冊 ASP.NET Core Data Protection 服務。
    .SetApplicationName((applicationName ?? "ApplicationWebsite.Local") + "." + builder.Environment.EnvironmentName) // 以應用名稱與執行環境隔離加解密金鑰用途。
    .SetDefaultKeyLifetime(TimeSpan.FromDays(90)); // 設定新金鑰使用期限；不應定期刪除仍需解密的舊金鑰。

if (!relaxedDevelopment) // 僅在嚴格環境執行正式金鑰儲存驗證。
{ // 開始此程式區塊。
    string? keyDirectory = builder.Configuration["Security:KeyDirectory"]; // 由正式環境組態指定私有目錄。
    if (string.IsNullOrWhiteSpace(keyDirectory) || !Path.IsPathFullyQualified(keyDirectory) || // 檢查金鑰路徑不可空白且必須為絕對路徑。
        !Directory.Exists(keyDirectory)) // 確認金鑰目錄已由部署程序建立。
    { // 開始此程式區塊。
        throw new InvalidOperationException("請事先建立並授權 Security:KeyDirectory 的絕對路徑。"); // 沒有安全金鑰目錄則拒絕啟動。
    } // 結束此程式區塊。

    string relativeToContent = Path.GetRelativePath(builder.Environment.ContentRootPath, Path.GetFullPath(keyDirectory)); // 檢查金鑰目錄位置。
    if (!Path.IsPathFullyQualified(relativeToContent) && // 判斷金鑰路徑是否位於 ContentRoot 相同磁碟範圍內。
        relativeToContent != ".." && // 若相對路徑不是指向上一層目錄，繼續檢查。
        !relativeToContent.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal)) // 拒絕未離開 ContentRoot 目錄樹的金鑰位置。
    { // 開始此程式區塊。
        throw new InvalidOperationException("金鑰目錄必須位於網站內容根目錄之外。"); // 防止將 Key Ring 放入網站檔案目錄。
    } // 結束此程式區塊。

    // 此分支採單機 Windows/IIS + 專用 AppPool 身分 + 使用者 DPAPI。
    if (!OperatingSystem.IsWindows()) // 檢查主機是否支援此範本選用的 Windows DPAPI。
    { // 開始此程式區塊。
        throw new PlatformNotSupportedException("此正式設定使用 Windows DPAPI；其他平台須另配置金鑰保護。"); // 非 Windows 環境拒絕錯誤套用 DPAPI 正式設定。
    } // 結束此程式區塊。

    dataProtection.PersistKeysToFileSystem(new DirectoryInfo(keyDirectory)) // 金鑰持久化至網站之外。
                  .ProtectKeysWithDpapi(); // 以當前 Windows 帳號保護靜態金鑰。
} // 結束此程式區塊。
// 需設定 IIS AppPool 身分、使用者設定檔、資料夾 ACL、備份及恢復策略。
// 若自訂 WebRoot 在 ContentRoot 外，還要確認金鑰目錄不在其內，也不可被任何靜態檔案端點公開。
// 多台 Web Server：改為共用 Key Ring + 適當憑證加密，不要直接共用使用者 DPAPI。
// Data Protection 不會自動加密 Session 內容、資料庫 JSON 或附件。

// ==========================================================
// 12. Workflow Options 與實際商業服務接入
// ==========================================================
builder.Services.AddOptions<ApplicationWorkflowSecurityOptions>() // 註冊九階段申請流程的安全組態型別。
    .Configure(options => // 設定 Workflow Options 的預設值。
    { // 開始此程式區塊。
        options.ExpirationMinutes = relaxedDevelopment ? 120 : 30; // 閒置期限。
        options.MaxLifetimeMinutes = relaxedDevelopment ? 480 : 120; // 絕對期限。
    }) // 結束此設定或回呼區塊。
    .BindConfiguration("Workflow") // 可由 appsettings 環境設定覆寫。
    .ValidateDataAnnotations() // 執行 Range 檢查。
    .Validate(options => options.MaxLifetimeMinutes >= options.ExpirationMinutes, // 驗證流程絕對期限不得比閒置期限短。
              "絕對有效期限不得短於閒置有效期限。") // 跨欄位設定檢核。
    .ValidateOnStart(); // 啟動時拒絕錯誤組態。

// TODO：在原專案完成實作後，加入實際註冊（請使用原專案 Namespace）。
// builder.Services.AddScoped<IApplicationWorkflowService, ApplicationWorkflowService>();
// builder.Services.AddScoped<IWorkflowRepository, WorkflowRepository>();
// 將第 04 區的 IWorkflowAccessValidator 改為實際 Adapter，呼叫 Workflow Service 驗證流程持有資格。
// 所有 GET/POST/AJAX Action 都透過伺服器端權威狀態，而非收到的 Step、ApplicationId、Hidden Input 決定權限。
// 每一步更新必須檢核 OwnerToken、CurrentStep、Status、雙重期限、Version，並在原子交易內保存資料。
// Step9 必須完整重新驗證後才能原子更新 Submitting；由後端對 SubmissionId 實作唯一約束與冪等性。
// 設定 Options 本身不會自動執行逾期、鎖定、狀態更新、資料清除或防重複送件。

// ==========================================================
// 13. Logging（保留預設 Providers，不輸出敏感 Request/Response）
// ==========================================================
builder.Logging.AddFilter("Microsoft.AspNetCore", // 調整 Microsoft.AspNetCore 類別的預設日誌等級。
    relaxedDevelopment ? LogLevel.Information : LogLevel.Warning); // 正式環境降低框架細節。
builder.Logging.AddFilter("System.Net.Http.HttpClient", LogLevel.Warning); // 減少 HTTP Client URL/追蹤資訊輸出。
// 保留 .NET 預設 Console/Debug/EventSource/Windows EventLog 等可用 Provider。
// 不啟用記錄 Request Body、Response Body、Cookie、Authorization Header 的 HTTP Logging。
// 業務資安事件應另外記錄：流程違規、驗證失敗、重複送件、SOAP 錯誤；記錄事件碼，不寫入個資或 Token。
// 即使 Development 也不能使用真實個資或讓例外、SOAP Fault、URL 把個資寫入日誌。

// ==========================================================
// 14. 建立應用程式、檢查必要的流程服務
// ==========================================================
var app = builder.Build(); // DI 容器建立完成，接下來配置 HTTP Pipeline。
if (!relaxedDevelopment) // 非本機開發模式必須先檢查實際安全服務。
{ // 開始此程式區塊。
    using var scope = app.Services.CreateScope(); // 從 Scoped 容器取出流程服務。
    if (scope.ServiceProvider.GetRequiredService<ILoginSessionValidator>() is DenyLoginSessionValidator) // 檢查登入票證撤銷/帳號狀態服務是否接入。
    { // 正式或測試環境不能使用拒絕全部登入的佔位服務。
        throw new InvalidOperationException("正式/測試環境尚未接入真正的 Login Session Validator。"); // 拒絕啟動，避免錯誤部署。
    } // 完成登入服務檢查。
    if (scope.ServiceProvider.GetRequiredService<IWorkflowAccessValidator>() is DenyWorkflowAccessValidator) // 檢查 Workflow Validator 是否仍為拒絕型佔位實作。
    { // 開始此程式區塊。
        throw new InvalidOperationException("正式/測試環境尚未接入真正的 Workflow Access Validator。"); // 防止上線後流程守門只有佔位實作。
    } // 結束此程式區塊。
} // 結束此程式區塊。
// 僅本機 Debug + Development 可保留拒絕型佔位服務以檢視公開登入頁；不會放行登入。
// 若新網站完全沒有九階段申請功能，可在確認沒有任何流程 Endpoint 後移除 Workflow 專屬註冊及檢查。

// ==========================================================
// 15. Forwarded Headers（先修正 IP / scheme）
// ==========================================================
if (trustedProxyStrings.Length > 0) // 已知自訂代理存在時才套用 Forwarded Headers Middleware。
{ // 開始此程式區塊。
    app.UseForwardedHeaders(); // 必須在 HSTS、HTTPS Redirection、IP Rate Limiting 之前執行。
} // 結束此程式區塊。

// ==========================================================
// 16. Security Headers（含錯誤與限流回應）
// ==========================================================
string csp = // 建立網站 Content Security Policy 完整字串。
    "default-src 'self'; " + // 資源預設僅允許本站。
    "script-src 'self'; " + // JS 只允許本站；舊版 inline script 移至外部檔案或導入 nonce/hash。
    "style-src 'self'; " + // CSS 只允許本站；inline CSS/jQuery UI 需實際測試。
    "img-src 'self' data:; " + // 允許本站圖片及必要的 data: 圖片。
    "font-src 'self'; " + // 字型限本站。
    "connect-src 'self'; " + // AJAX/Fetch/WebSocket 等連線限本站，不應直接呼叫內部 SOAP。
    "object-src 'none'; " + // 禁止 plug-in/object/embed。
    "frame-ancestors 'none'; " + // 禁止其他網頁 iframe 嵌入本網站（Clickjacking）。
    "base-uri 'self'; " + // 限制 HTML base URL。
    "form-action 'self'; "; // 表單僅提交本站；外部身分核驗需另行評估。

app.Use(async (context, next) => // 加入全域 HTTP Response Security Headers Middleware。
{ // 開始此程式區塊。
    context.Response.OnStarting(() => // 在回應標頭送出之前執行安全標頭設定。
    { // 開始此程式區塊。
        var headers = context.Response.Headers; // Response Headers 正式送出前設定。
        headers["X-Content-Type-Options"] = "nosniff"; // 禁止瀏覽器推測 MIME Type。
        headers["X-Frame-Options"] = "DENY"; // 相容較舊客戶端的 Clickjacking 防護。
        headers["Referrer-Policy"] = "no-referrer"; // 不將本文 URL 放入 Referrer。
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"; // 不使用上述瀏覽器功能。
        headers["Cross-Origin-Opener-Policy"] = "same-origin"; // 跨來源視窗隔離；第三方驗證彈窗需測試。
        headers["Cross-Origin-Resource-Policy"] = "same-origin"; // 限制其他來源載入本站資源。
        headers["X-XSS-Protection"] = "0"; // 停用過時的瀏覽器 XSS Auditor；改依賴正確編碼與 CSP。
        headers[relaxedDevelopment ? "Content-Security-Policy-Report-Only" : // 本機放寬模式使用 CSP Report-Only，否則使用強制 CSP。
                                    "Content-Security-Policy"] = csp; // Debug 本機先報告；其他環境強制執行。
        headers.Remove("X-Powered-By"); // 只移除此應用程式可控制的 Header。
        headers.Remove("X-AspNet-Version"); // 減少版本資訊。
        headers.Remove("X-AspNetMvc-Version"); // 減少舊 MVC 版本資訊。
        return Task.CompletedTask; // 通知 OnStarting 執行完成。
    }); // 結束此設定或回呼區塊。
    await next(); // 繼續執行 Pipeline。
}); // 結束此設定或回呼區塊。
// 若有 WebCam 掃證、CDN、SSO/OTP 回跳或外部元件，必須調整精確白名單並測試。
// CSP Report-Only 不會阻擋違規，也未設定集中式 CSP Report Endpoint；可先用 Console 觀察。

// ==========================================================
// 17. 全域 Exception Handling / HSTS
// ==========================================================
if (relaxedDevelopment) // 只有 Debug 與 Development 同時成立才顯示詳細開發錯誤。
{ // 開始此程式區塊。
    app.UseDeveloperExceptionPage(); // 只有本機可信 Debug + Development 才允許詳細例外。
} // 結束此程式區塊。
else // 其他環境使用一般錯誤回應。
{ // 開始此程式區塊。
    // 使用內部錯誤分支，不重新路由到 Workflow Filter，也不需公開錯誤 Action。
    app.UseExceptionHandler(errorApp => // 註冊正式環境全域例外處理 Middleware。
    { // 開始此程式區塊。
        errorApp.Run(async context => // 建立不重新進入 MVC 的獨立錯誤回應分支。
        { // 開始此程式區塊。
            context.Response.StatusCode = StatusCodes.Status500InternalServerError; // 一般伺服器錯誤。
            context.Response.Headers["Cache-Control"] = "no-store"; // 不快取錯誤內容。
            context.Response.ContentType = "text/plain; charset=utf-8"; // 純文字一般性錯誤訊息。
            await context.Response.WriteAsync("系統暫時無法處理，請稍後再試。"); // 不暴露 Stack Trace、SQL、SOAP Fault。
        }); // 結束此設定或回呼區塊。
    }); // 結束此設定或回呼區塊。
    if (!app.Environment.IsDevelopment()) // 檢查是否為非 Development 執行環境。
    { // 開始此程式區塊。
        app.UseHsts(); // 只在非 Development 的 HTTPS 回應加上 HSTS。
    } // 結束此程式區塊。
} // 結束此程式區塊。
app.UseHttpsRedirection(); // 請求在後續處理前轉向 HTTPS。

// ==========================================================
// 18. HTTP Method 白名單
// ==========================================================
app.Use(async (context, next) => // 加入 HTTP Method 白名單 Middleware。
{ // 開始此程式區塊。
    string method = context.Request.Method; // 取得真正的 HTTP Method。
    if (!HttpMethods.IsGet(method) && !HttpMethods.IsHead(method) && !HttpMethods.IsPost(method)) // 拒絕 GET、HEAD、POST 以外的方法。
    { // 開始此程式區塊。
        context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed; // 假設此網站只需要 GET/HEAD/POST。
        context.Response.Headers["Allow"] = "GET, HEAD, POST"; // 回傳本網站支援的方法。
        context.Response.Headers["Cache-Control"] = "no-store"; // 不快取拒絕回應。
        return; // 不讓其他 HTTP Method 繼續至 MVC。
    } // 結束此程式區塊。
    await next(); // 合法 HTTP Method 繼續處理。
}); // 結束此設定或回呼區塊。
// 此限制不取代每個 Action 的 [HttpGet]/[HttpPost]；如果業務確實需要 PUT/PATCH/DELETE，再逐一審核加入。
// 不啟用 HTTP Method Override、CORS、Directory Browsing 或 ServeUnknownFileTypes。

// ==========================================================
// 19. Routing 與 No-Cache（登入及所有非公開靜態資源回應）
// ==========================================================
app.UseRouting(); // 先辨識 Endpoint，讓 Rate Limiter/Request Timeout/Cache 政策取得 Metadata。

app.Use(async (context, next) => // 加入 Response Cache-Control Middleware。
{ // 開始此程式區塊。
    if (context.GetEndpoint()?.Metadata.GetMetadata<PublicStaticAssetAttribute>() is null) // 除明確公開的靜態資源外，一律禁止快取（含 401/403、MVC、其他敏感端點）。
    { // 開始此程式區塊。
        context.Response.OnStarting(() => // 延後至 Response 啟動時設定禁止快取標頭。
        { // 開始此程式區塊。
            context.Response.Headers["Cache-Control"] = "no-store, no-cache, max-age=0"; // 所有 MVC 回應禁止儲存。
            context.Response.Headers["Pragma"] = "no-cache"; // 相容舊式 HTTP 客戶端。
            context.Response.Headers["Expires"] = "0"; // 視為過期。
            return Task.CompletedTask; // 完成安全快取 Header 設定的非同步回呼。
        }); // 結束此設定或回呼區塊。
    } // 結束此程式區塊。
    await next(); // MVC 回應的 CSRF 失敗、流程拒絕及限流等也能套用標頭。
}); // 結束此設定或回呼區塊。
// 只有 MapStaticAssets 明確標記的公開 CSS/JS/圖片保留正常快取。
// no-store 不能保證瀏覽器絕不顯示歷史頁面；每個 GET/POST 仍須驗證授權及流程。
// Minimal API 不經 MVC Filter；新增時要另外設定資源授權、CSRF 與輸入驗證。

// ==========================================================
// 20. Rate Limiting、Timeout、Session、Authentication、Authorization
// ==========================================================
app.UseRateLimiter(); // 先限制 IP 與並行，再分配後續 Session/業務資源。
app.UseRequestTimeouts(); // Routing 之後、Endpoint 之前執行 Timeout Policy。
app.UseSession(); // MVC Controller/Resource Filter/Service 可取得 Server Side Session。
app.UseAuthentication(); // [新增] 讀取與驗證 Authentication Cookie，建立 HttpContext.User。
app.UseAuthorization(); // [新增] 在進入 Endpoint 前檢查 FallbackPolicy、Authorize、Role、Permission。
// Authentication 必須在 Authorization 之前；若未來依使用者限流，要調整 Authentication 與 Rate Limiting 順序。
// 目前 Rate Limiting 只用 IP；若具名政策改讀 Session，需重新設計中介軟體先後順序。
// MVC 執行時先經 CSRF Authorization Filter，再執行 Workflow Resource Filter，之後才 Model Binding/Action。

// ==========================================================
// 21. .NET 10 靜態資源與 MVC Endpoint
// ==========================================================
app.MapStaticAssets() // 建置時已知的 wwwroot/RCL 公開 CSS、JS、圖片等。
    .WithMetadata(new PublicStaticAssetAttribute()) // 明確標記公開資源，供 No-Cache Middleware 辨識。
    .AllowAnonymous(); // [新增] 登入頁未登入時也能載入公開 CSS/JS/圖片；避免 FallbackPolicy 阻擋。
// 不加入 UseStaticFiles，避免覆蓋 MapStaticAssets 的最佳化；若需要動態公開檔案，再明確指定獨立公開目錄。
// wwwroot 絕對不可放個資、暫存附件、憑證、金鑰、設定檔、後端資料或 SOAP WSDL 的私有副本。

app.MapControllerRoute( // 註冊 MVC 傳統 Controller/Action 路由。
    name: "default", // MVC 傳統路由名稱。
    pattern: "{controller=Home}/{action=Index}/{id?}") // 例如 /Application/Step2。
    .WithStaticAssets(); // .NET 10 靜態資源整合。
// 所有 MVC Action 仍由全域 WorkflowGuardFilter 明確判斷；角色/資源授權仍須另行驗證。

app.Run(); // 啟動網站並接受 HTTP/HTTPS 請求。

// ==========================================================
// 22. 共用 IP 分區方法
// ==========================================================
static RateLimitPartition<string> IpFixedWindow(HttpContext context, int permitLimit) // 宣告共用 IP 固定視窗分區限流函式。
{ // 開始此程式區塊。
    IPAddress? address = context.Connection.RemoteIpAddress; // 取自連線（或可信代理修正後）的 IP。
    if (address?.IsIPv4MappedToIPv6 == true) address = address.MapToIPv4(); // 正規化 IPv4-mapped IP。
    string key = address?.ToString() ?? "unknown"; // 無法取得 IP 時共用受限分區。
    return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions // 使用正規化後的 IP 分區鍵建立 Fixed Window Limiter。
    { // 開始此程式區塊。
        PermitLimit = permitLimit, // 每個視窗允許次數。
        Window = TimeSpan.FromMinutes(1), // 一分鐘固定視窗。
        QueueLimit = 0, // 不排隊。
        QueueProcessingOrder = QueueProcessingOrder.OldestFirst, // 若配置排隊順序，採用最早請求優先；目前不允許排隊。
        AutoReplenishment = true // 每個視窗刷新額度。
    }); // 結束此設定或回呼區塊。
} // 結束此程式區塊。

// ==========================================================
// 23. 流程守門與登入票證元件（單檔可閱讀，可拆至 Filters / Services / Options）
// ==========================================================
namespace ApplicationSecurity // 安全共用型別命名空間。
{ // 開始宣告本檔共用安全型別。
    public sealed class PublicStaticAssetAttribute : Attribute { } // 只由 MapStaticAssets 使用，表示建置時已確認為公開的靜態資源。

    [AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = true)] // 明確標在個別登入後 MVC Action。
    public sealed class AuthenticatedApplicationActionAttribute : Attribute { } // 新增：不屬於匿名九階段流程的登入業務 Action；仍需授權與逐筆資料驗證。

    public static class LoginSecurityClaims // 登入票證自訂 Claims 名稱與識別碼格式。
    { // 開始共用登入 Claim 定義。
        public const string SessionId = "LoginSessionId"; // 每次登入獨立產生的高熵隨機 ID。
        public const string LoginTime = "LoginTime"; // 初次登入 UTC Unix 秒數。
        public const string SecurityVersion = "SecurityVersion"; // 帳號密碼/角色/權限版本，來自可信任權威資料。
        public static string CreateSessionId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32)); // 使用 CSPRNG 產生 256-bit 隨機 ID；不能用帳號或時間當登入 ID。
        public static bool IsValidSessionId(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit); // 固定 64 字元十六進位；格式正確不代表已登入。
    } // 結束 Claim 定義。

    public interface ILoginSessionValidator // 公司 DB/Redis 的登入票證狀態驗證契約。
    { // 開始服務介面。
        Task<bool> ValidateAsync(HttpContext context, string userId, string loginSessionId, string securityVersion, // 以已驗證 Cookie 中的 Claims 查詢權威紀錄。
            DateTimeOffset now, TimeSpan idleTimeout, TimeSpan absoluteTimeout, CancellationToken cancellationToken); // 伺服器時間、精確閒置/絕對有效期限及取消訊號。
        // 實作要求：找出登入 ID 對應紀錄；確認 UserId、目前帳號啟用狀態及 SecurityVersion 完全一致。
        // Cookie 正在驗證時 HttpContext.User 可能尚未更新；請使用此介面提供的已解密 Claims 參數。
        // 實作要求：檢查 IsRevoked、初次 LoginTime、LastActiveTime、絕對有效期限；不可只相信 Cookie。
        // 實作要求：在單一原子操作中檢核並更新合格的有效操作時間；不可在逾期/撤銷後復活紀錄。
        // 靜態檔、輪詢、背景請求不得延長精確閒置期限；由服務辨識真正有效業務操作。
        // DB/Redis 讀取失敗、資料不存在、版本不符或逾期，一律不能回傳 true；故障可回 503/500。
        // 登出、修改密碼、停權、權限變更應原子撤銷相關登入紀錄或更新安全版本。
    } // 結束介面；不包含實際 DB/Redis 命令。

    public sealed class DenyLoginSessionValidator : ILoginSessionValidator // 未接入正式身分服務時使用安全佔位。
    { // 開始拒絕型服務。
        public Task<bool> ValidateAsync(HttpContext context, string userId, string loginSessionId, string securityVersion, // 接收待驗證的登入識別資料。
            DateTimeOffset now, TimeSpan idleTimeout, TimeSpan absoluteTimeout, CancellationToken cancellationToken) // 接收時間與取消訊號。
            => Task.FromResult(false); // 預設永遠拒絕，禁止假驗證成功。
    } // 結束拒絕型服務。

    // 所有設定都必須由真正的 Workflow Service 落實，並非 ASP.NET Core 自動執行。
    public sealed class ApplicationWorkflowSecurityOptions // 定義九階段 Workflow 的安全組態物件。
    { // 開始此程式區塊。
        [Range(1, 1440)] public int ExpirationMinutes { get; set; } = 30; // 流程閒置期限。
        [Range(1, 1440)] public int MaxLifetimeMinutes { get; set; } = 120; // 流程絕對期限。
        [Range(1, 10)] public int MaxValidationAttempts { get; set; } = 5; // 僅適用需要限制錯誤次數的敏感驗證。
        [Range(1, 10)] public int MaxActiveWorkflowsPerSession { get; set; } = 1; // 進行中申請數上限。
    } // 結束此程式區塊。

    // 只能用在確認可匿名公開存取、且不會讀取他人申請資料的 Action。
    [AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = true)] // 限制公開用途標記只能套用於個別方法。
    public sealed class PublicApplicationActionAttribute : Attribute { } // 定義公開用途標記，只略過既有流程驗證，不略過 Endpoint 授權。

    // 1～9 表示需合法到達的申請 Step；10 表示已 Completed 的受保護結果頁。
    [AttributeUsage(AttributeTargets.Method, AllowMultiple = false, Inherited = true)] // 限制要求既有流程階段的標記只能套用於個別方法。
    public sealed class RequireWorkflowStepAttribute(int step) : Attribute // 定義帶有必要流程階段參數的 Action 標記。
    { // 開始此程式區塊。
        public int Step { get; } = step is >= 1 and <= 10 // 檢查必要流程階段必須介於 1 至 10。
            ? step : throw new ArgumentOutOfRangeException(nameof(step)); // 防止設定不存在的 Step。
    } // 結束此程式區塊。

    // 流程存取資格是業務授權，不等於登入身分驗證。
    public interface IWorkflowAccessValidator // 定義真正 Workflow 存取資格驗證服務的介面。
    { // 開始此程式區塊。
        Task<bool> CanAccessAsync(HttpContext context, int requiredStep, CancellationToken cancellationToken); // 非同步驗證本次請求是否具備指定階段的流程持有資格。
        // 實作須從伺服器 Session 取得 ApplicationId + OwnerToken，查詢權威 DB/Redis，
        // 驗證 OwnerTokenHash、CurrentStep、Status、閒置/絕對期限、已驗證步驟。
        // Step10 須確認 Completed 且仍允許該流程持有人查看結果。
        // 驗證失敗、資料不存在或儲存服務故障都不得回傳 true。
    } // 結束此程式區塊。

    // 安全佔位：不假裝知道既有系統的資料表、商業規則或 SOAP 服務。
    public sealed class DenyWorkflowAccessValidator : IWorkflowAccessValidator // 預設拒絕所有受保護流程的安全佔位實作。
    { // 開始此程式區塊。
        public Task<bool> CanAccessAsync(HttpContext context, int requiredStep, CancellationToken cancellationToken) // 實作流程驗證介面並接收 HTTP 脈絡、必要階段與取消權杖。
            => Task.FromResult(false); // 未接入正式服務，一律拒絕受保護的 Action。
    } // 結束此程式區塊。

    // Resource Filter 在 Model Binding 前檢核流程，且不依賴容易被修改的 URL Step 值。
    public sealed class WorkflowGuardFilter(IWorkflowAccessValidator validator) : IAsyncResourceFilter // 全域 MVC Resource Filter，注入真正的流程驗證服務。
    { // 開始此程式區塊。
        public async Task OnResourceExecutionAsync(ResourceExecutingContext context, ResourceExecutionDelegate next) // 在 Model Binding 前執行公開、登入業務及流程用途守門檢查。
        { // 開始此程式區塊。
            var endpoint = context.HttpContext.GetEndpoint(); // 目前已選出的 MVC Endpoint。
            var publicAction = endpoint?.Metadata.GetMetadata<PublicApplicationActionAttribute>(); // 是否明確公開。
            var protectedStep = endpoint?.Metadata.GetMetadata<RequireWorkflowStepAttribute>(); // 此 Action 要求的合法階段。

            var authenticatedAction = endpoint?.Metadata.GetMetadata<AuthenticatedApplicationActionAttribute>(); // 是否明確宣告一般登入業務 Action。
            int markerCount = (publicAction is null ? 0 : 1) + (protectedStep is null ? 0 : 1) + (authenticatedAction is null ? 0 : 1); // 三種用途互斥，必須恰好選一種。
            if (markerCount != 1) // 未標記或同時標記多種用途時，不允許進入 Model Binding。
            { // 開始預設拒絕。
                context.Result = new StatusCodeResult(StatusCodes.Status403Forbidden); // 未宣告或標記衝突，一律拒絕。
                return; // 中止本次 MVC 請求。
            } // 結束用途檢查。

            if (publicAction is not null) // 登入/公開說明/初始申請等不須驗證既有流程的 Action。
            { // 開始公開用途分支。
                await next(); // 略過 Workflow 檢查；仍須通過 Endpoint 授權、全域 CSRF 及 Rate Limiting。
                return; // 結束此分支。
            } // 結束公開用途分支。

            if (authenticatedAction is not null) // 新增：一般登入後業務，不需九階段 Workflow 驗證。
            { // 開始登入業務檢查。
                if (context.HttpContext.User.Identity?.IsAuthenticated != true || endpoint?.Metadata.GetMetadata<IAllowAnonymous>() is not null) // 必須已登入，且不可與 AllowAnonymous 標記衝突。
                { // 登入業務標記衝突或未登入。
                    context.Result = new StatusCodeResult(StatusCodes.Status403Forbidden); // 拒絕繞過登入/角色政策的危險設定。
                    return; // 中止本次 MVC 請求。
                } // 結束登入業務檢查。
                await next(); // 通過身分守門；Controller/Service 仍需做每筆資料與操作權限檢查。
                return; // 結束登入業務分支，不執行匿名 Workflow Validator。
            } // 結束登入業務分支。

            if (protectedStep is null) // 防禦性檢查：其餘唯一合法分支必須具有流程階段標記。
            { // 缺少必要流程階段。
                context.Result = new StatusCodeResult(StatusCodes.Status403Forbidden); // 預設拒絕。
                return; // 中止本次 MVC 請求。
            } // 結束流程標記檢查。

            // 讀取權威資料、驗證目前匿名 Session 對該流程的持有資格及狀態。
            bool allowed = await validator.CanAccessAsync( // 非同步呼叫正式流程驗證服務進行權威資料檢核。
                context.HttpContext, protectedStep.Step, context.HttpContext.RequestAborted); // 傳入 HTTP Context、必要流程階段及本次請求的取消權杖。

            if (!allowed) // 若無合法流程持有資格即拒絕進入 Action。
            { // 開始此程式區塊。
                context.Result = new StatusCodeResult(StatusCodes.Status403Forbidden); // 禁止跳步、逾期或他人流程。
                return; // 中止 MVC 請求，不執行 Model Binding 或 Action。
            } // 結束此程式區塊。

            await next(); // 進入 Model Binding 與 Controller。
            // 注意：此處的讀取檢核不代表有權更新資料；Service Layer 寫入時須原子重新驗證。
        } // 結束此程式區塊。
    } // 結束此程式區塊。
} // 結束此程式區塊。

/*
===================================================================
接入原 MVC Controller 的必要方式（本段為示意，不是可直接送件的程式）
===================================================================

using ApplicationSecurity; // 共用流程與登入安全標記。
using Microsoft.AspNetCore.RateLimiting; // Action 具名限流。
using Microsoft.AspNetCore.Http.Timeouts; // Action 專屬逾時。
using Microsoft.AspNetCore.Authorization; // 明確指定是否允許匿名。

[HttpGet, AllowAnonymous, PublicApplicationAction]                          // 初始空白 Step1 頁面。
[HttpPost, AllowAnonymous, PublicApplicationAction, EnableRateLimiting("StartApplication")]
                                                            // Step1 POST，伺服器驗證成功才建立申請。
[HttpGet, AllowAnonymous, RequireWorkflowStep(2)]                            // 顯示 Step2，必須有合法流程。
[HttpPost, AllowAnonymous, RequireWorkflowStep(2)]                           // 提交 Step2，Service 原子驗證/更新。
[HttpGet, AllowAnonymous, RequireWorkflowStep(9)]                            // 顯示 Step9。
[HttpPost, AllowAnonymous, RequireWorkflowStep(9), EnableRateLimiting("SubmitApplication"),
 RequestTimeout("SubmitApplication")]                       // Step9 最終送件。
[HttpGet, AllowAnonymous, RequireWorkflowStep(10)]                           // Completed 的結果頁。

Home/Index、公開說明頁等若真的允許匿名，需明確 [AllowAnonymous, PublicApplicationAction]。
若申請流程應先登入，移除上列 Step Actions 的 [AllowAnonymous]；仍須驗證流程所有權及登入帳號的關聯。
勿在任何會顯示個資或操作既有流程的 Action 隨意套用公開屬性。
未套用任何合法用途標記的 MVC Action 在通過 Endpoint 授權後回傳 403；未登入則先 Challenge。
本檔的預設 DenyWorkflowAccessValidator 永遠拒絕受保護流程，DenyLoginSessionValidator 永遠拒絕登入票證。
請將第 04 區的服務註冊換成公司既有 Workflow Service 的 Adapter。
完整資料放 Server；RedirectToAction(nameof(Step2)) 不帶任何個資。
Step1～8、Step9 的輸入需使用專用 ViewModel + ModelState + 商業規則。
最終送件須持久化 SubmissionId 及狀態；若後端逾時須查核是否完成。

===================================================================
[新增] AccountController 必要安全接入方式（示意，不是完整 Controller）
===================================================================
// GET /Account/Login：       [HttpGet, AllowAnonymous, PublicApplicationAction]
// POST /Account/Login：      [HttpPost, AllowAnonymous, PublicApplicationAction, EnableRateLimiting("Login")]
// GET /Account/AccessDenied：[HttpGet, AllowAnonymous, PublicApplicationAction]（僅一般錯誤訊息，不可有個資）
// POST /Account/Logout：     [HttpPost, Authorize, AuthenticatedApplicationAction]
// GET /Member/Index：        [HttpGet, Authorize, AuthenticatedApplicationAction]
// GET /Admin/Index：         [HttpGet, Authorize(Policy = "AdminOnly"), AuthenticatedApplicationAction]
// POST 忘記密碼：            [HttpPost, AllowAnonymous, PublicApplicationAction, EnableRateLimiting("ForgotPassword")]
// POST 發送 OTP：            [HttpPost, AllowAnonymous, PublicApplicationAction, EnableRateLimiting("SendOTP")]
// POST 驗證 OTP：            [HttpPost, AllowAnonymous, PublicApplicationAction, EnableRateLimiting("VerifyOTP")]
// 所有 POST 已有全域 AutoValidateAntiforgeryToken；Razor Form 仍須發 CSRF Token，AJAX 要送 X-CSRF-TOKEN。
// 禁止對登入、登出等 POST 使用 [IgnoreAntiforgeryToken] 或 [DisableRateLimiting]。

登入 POST 必須先以公司可信賴 DB/AD/SOAP 驗證帳密、鎖定狀態及必要 MFA。
帳號不存在、密碼錯誤、已鎖定等，使用一致的外部錯誤訊息、狀態碼與合理一致的處理時間。
若自管密碼，使用經審查的 Argon2id 或 ASP.NET Core Identity PasswordHasher；不得保存明文或可逆密碼。
將登入成功資料與伺服器端登入紀錄原子保存後再簽發 Cookie；驗證/儲存失敗不得簽發。

登入成功後的 Controller 程式片段（僅在真實驗證完成後執行，變數由正式服務提供）：
// string sid = LoginSecurityClaims.CreateSessionId(); // 每次登入重新產生 256-bit 隨機識別碼。
// var now = DateTimeOffset.UtcNow; // 初次登入 UTC 時間。
// TODO: 先在權威 DB/Redis 保存 sid、userId、securityVersion、LoginTime、LastActiveTime、ExpiresAt、IsRevoked。
// TODO: 清除/隔離登入前 Session，撤銷登入前的舊登入識別；必要時在下一個 Request 建立新 Session ID。
// HttpContext.Session.Clear(); // 只清除 Session 資料，不會自動產生新 Session ID。
// var claims = new List<Claim> // 需 using System.Collections.Generic; 只加入最小必要 Claims。
// {
//     new Claim(ClaimTypes.NameIdentifier, userId), // 伺服器驗證得到的 UserId。
//     new Claim(LoginSecurityClaims.SessionId, sid), // 新的登入識別碼。
//     new Claim(LoginSecurityClaims.LoginTime, now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture)), // 絕對期限起點。
//     new Claim(LoginSecurityClaims.SecurityVersion, securityVersion) // 帳號目前安全版本。
// };
// TODO: 從伺服器端權限來源加入可信任 Role/Permission Claims；不能採用表單送來的角色。
// var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme); // 建立身分。
// await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity), // 簽發登入 Cookie。
//     new AuthenticationProperties { IsPersistent = false, AllowRefresh = true }); // 不發持久登入 Cookie，允許滑動續期。
// if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl)) return LocalRedirect(returnUrl); // 防止 Open Redirect。
// return RedirectToAction("Index", "Home"); // 沒有合法本站 ReturnUrl 時回到預設頁面。
// 不要覆寫 ExpiresUtc 來延長票證期限；登入逾時、Session 逾時與 Workflow 逾時獨立運作。

登出 POST 的處理順序：
1. 使用目前 Authentication Claims 取得登入 ID，先在 DB/Redis 原子撤銷該登入識別碼。
2. 清除 Session 的資料；若要換 ID，須清除舊 Cookie 與舊伺服器狀態並於下一個 Request 建立新 Session。
3. await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme); // 令瀏覽器移除登入 Cookie。
4. 導向 Login；不要把帳號、OTP 或 Token 放 QueryString。
5. 單純 SignOutAsync 只刪瀏覽器 Cookie，無法撤銷已被複製的 Cookie；ILoginSessionValidator 必須拒絕已撤銷的 ID。

資料表/服務接入：
- LoginSession 建議欄位：LoginSessionId、UserId、LoginTime、LastActiveTime、ExpiresAt、IsRevoked、SecurityVersion。
- LoginSessionId 是敏感識別資料；建議儲存可安全索引的雜湊，避免直接記入 Log。
- 登入紀錄服務應具備原子的檢核、活動時間更新、單一/全帳號撤銷與逾期清除。
- 單機也不可把登入驗證、帳號鎖定或永久撤銷狀態只放一般 Session 內；需權威儲存。
- 將第 07A 區的 DenyLoginSessionValidator 換成公司的 ILoginSessionValidator 實作。
- 若使用 AD/LDAP/SSO，遵循組織的密碼、MFA、帳號鎖定、登入與登出政策；本檔不是 SSO/OIDC 範本。
- 登入稽核事件：成功、失敗、鎖定、解鎖、登出、撤銷、MFA 異常；不得記錄密碼、OTP、Cookie、Token。
- 機密資料與交易操作需重新驗證身分/必要 MFA，並逐筆檢查所有權、授權及交易額度。
- 登入 POST 建議專用 ViewModel、欄位長度、ModelState，禁止明文密碼寫入 Log、TempData 或 Session。
- Cookie、CSRF、Session Cookie 名稱和 Data Protection ApplicationName 必須依站台隔離；
  若同 Host 另有不同信任等級網站，優先使用不同 Host，不能僅依 Cookie 名稱隔離。

===================================================================
appsettings.Development.json（範例；不需放正式憑證或個資）
===================================================================
{
  "AllowedHosts": "localhost;127.0.0.1;[::1]",
  "Workflow": {
    "ExpirationMinutes": 120,
    "MaxLifetimeMinutes": 480
  }
}
使用 Visual Studio HTTPS launch profile，並信任本機開發憑證。

===================================================================
appsettings.Production.json（範例；必須換成真實部署值）
===================================================================
{
  "AllowedHosts": "apply.company.example",
  "Security": {
    "ApplicationName": "Company.Apply",
    "KeyDirectory": "D:\\SecureKeys\\Company.Apply",
    "SingleInstanceSession": true,
    "TrustedProxies": []
  },
  "Workflow": {
    "ExpirationMinutes": 30,
    "MaxLifetimeMinutes": 120,
    "MaxValidationAttempts": 5,
    "MaxActiveWorkflowsPerSession": 1
  }
}
Security:SingleInstanceSession 只可在確定單一 IIS Worker、接受回收後 Session 遺失時設 true。
多機改用 Redis/SQL Server Session 與共用加密 Key Ring，並調整上方保護設定。
Staging 使用正式強度與各自的 Host、ApplicationName、KeyDirectory；不要共用正式資料。

===================================================================
Program.cs 之外的必要安全設定（不能省略）
===================================================================
- 後端 WCF/.svc、ASMX/.asmx 不開放公網；Firewall 只允許 MVC 主機連到指定後端。
- IIS 後端限制來源 IP；強制 HTTPS + Windows 服務帳號/Kerberos 或 mTLS 等獨立服務驗證。
- SOAP Client 只使用固定設定的 HTTPS Endpoint；禁止從 Request/QueryString 接收目標 URL。
- 保持伺服器憑證驗證；設定 Binding/Client timeout、訊息大小/ReaderQuotas，
  禁止不安全的 XML DTD/外部解析器，不盲目 retry 不具冪等性的送件。
- IIS Request Filtering 同步設定 maxAllowedContentLength、maxUrl、maxQueryString、
  禁止 TRACE/TRACK、移除支援的 Server Header、關閉 Directory Browse。
- 正式環境 IIS/WAF 限制公網入口、TLS、可信任代理；不允許外部繞過 WAF 存取 Origin。
- SQL 參數化；Razor 預設輸出編碼、不濫用 Html.Raw；檔案安全審查與隔離。
- Session/DB/Redis 最小權限、加密與資料逾期清除；勿記錄個資、Cookie、Token、SOAP 封包。
- DTO/ViewModel 最小化：避免把完整 WCF Response 或累積個資回傳瀏覽器。
- 若需證明申請人真實身分，另行使用 OTP/憑證等核身；匿名 Session 只代表流程持有資格。
- .csproj：NuGetAudit、EnableNETAnalyzers、CI/SCA/SAST；使用受支援的 .NET 10 最新安全修補版本。
- 測試：缺/錯 CSRF、Step1 直跳 Step9 GET/POST、他人 ApplicationId、逾期、並行提交、
  重複送件、SOAP Timeout 後查核、CSP 違規、429、超大 Body、HTTP/不允許 Host、正式例外無詳細資訊。
- 登入測試：未登入存取、登入 Cookie 旗標、登入錯誤計數、MFA、CSRF、外部 ReturnUrl、角色越權、
  閒置/絕對期限、登出後重放舊 Cookie、帳號停權後重放、權限改變、並行撤銷、資料越權。
- 驗證所有受保護 Action 未正確標記時拒絕；Login 頁應能載入公開靜態資源，敏感附件不得公開。
- .NET 10 已知 API Endpoint 預設 401/403，不應導向登入 HTML；一般 MVC 網頁維持預設登入導向。
- 參考：https://learn.microsoft.com/aspnet/core/security/authentication/cookie?view=aspnetcore-10.0
- 參考：https://learn.microsoft.com/aspnet/core/fundamentals/middleware/?view=aspnetcore-10.0
- 參考：https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- 參考：https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
===================================================================
*/
