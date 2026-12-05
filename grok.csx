//grok on the user's own X account through the subscription proxy: gatto -e grok, a device code the first time
using System.Net.Http;

const string ClientId = "b1a00492-073a-47ea-816f-4c329264a828";   //the grok cli's public client id
const string Scope = "openid profile email offline_access grok-cli:access api:access";
const string AuthHost = "https://auth.x.ai";
const string ProxyHost = "https://cli-chat-proxy.grok.com";
const string StableUrl = "https://x.ai/cli/stable";
const int Window = 256000;   //the context size asked for, taken for a model whose list offers it, the provider's own default otherwise
const string FallbackVersion = "1.0.77";   //what the stable page answered when this was written, above the enforced floor of that day
var skew = TimeSpan.FromMinutes(2);
var versionRx = new System.Text.RegularExpressions.Regex(@"^\d+\.\d+\.\d+(-[\w.]+)?$");

//one client for every call, untimed, each call holding its own deadline
var http = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };

//the bearer last handed to core, which a 401 names as the refused one
string lastBearer = null;

//one lock per secrets file across every gatto process of this user, so a rotated refresh token is presented once
var readable = string.Concat(Secrets.Path.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) ? c : '_'));
var lockName = "gatto-grok-" + (readable.Length <= 200 ? readable
    : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(readable))));   //a lock name stops near 260 characters, so a deep home is named by its hash

JsonElement Parse(string text)
{
    try { return JsonDocument.Parse(text).RootElement.Clone(); }
    catch (JsonException) { return default; }
}

string Text(JsonElement e, string key) =>
    e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : null;

//the provider's own sentence for a refusal, its description first
string Sentence(JsonElement body, int status) => Text(body, "error_description") ?? Text(body, "error") ?? $"the provider answered {status}";

//a synchronous call under what is left of the caller's deadline, since the refresh runs inside a lock one thread holds
(int Status, JsonElement Body) Send(HttpRequestMessage req, DateTime deadline)
{
    var left = deadline - DateTime.UtcNow;
    if (left <= TimeSpan.Zero) throw new TimeoutException();
    using var cts = new CancellationTokenSource(left);
    try
    {
        using var resp = http.Send(req, cts.Token);
        using var reader = new System.IO.StreamReader(resp.Content.ReadAsStream(cts.Token));
        return ((int)resp.StatusCode, Parse(reader.ReadToEnd()));
    }
    catch (OperationCanceledException) { throw new TimeoutException(); }
}

HttpRequestMessage Form(string url, Dictionary<string, string> fields) =>
    new(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(fields) };

T Locked<T>(DateTime deadline, Func<T> inside, Func<T> busy)
{
    using var gate = new Mutex(false, lockName);
    var wait = deadline - DateTime.UtcNow;
    if (wait > TimeSpan.FromSeconds(5)) wait = TimeSpan.FromSeconds(5);
    if (wait < TimeSpan.Zero) wait = TimeSpan.Zero;
    bool owned;
    try { owned = gate.WaitOne(wait); }
    catch (AbandonedMutexException) { owned = true; }   //a holder that died hands the lock over, and the re-read inside decides what is left to do
    if (!owned) return busy();
    try { return inside(); }
    finally { gate.ReleaseMutex(); }
}

//access, refresh and expiry land in one write, and the account label only with a login
void Store(JsonElement token, string account)
{
    var values = new Dictionary<string, string>
    {
        ["access"] = Text(token, "access_token") ?? throw new Exception("the login answered no access token"),
        ["expires"] = DateTimeOffset.UtcNow.AddSeconds(token.TryGetProperty("expires_in", out var e) && e.TryGetInt32(out var s) ? s : 3600).ToString("o"),
    };
    if (Text(token, "refresh_token") is { } refresh) values["refresh"] = refresh;
    if (account is not null) values["account"] = account;
    Secrets.Set(values);
}

DateTimeOffset Expiry() =>
    DateTimeOffset.TryParse(Secrets.Get("expires"), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var at)
        ? at : DateTimeOffset.MinValue;

//refreshed, none (no refresh token), dead (the provider refused it and the secrets are gone), busy (another session holds the lock) or failed
(string Kind, string Why) Refresh(string held, DateTime deadline) => Locked(deadline, () =>
{
    var refresh = Secrets.Get("refresh");
    if (refresh is null) return ("none", null);
    if (held is not null && Secrets.Get("access") != held) return ("refreshed", null);   //another session already exchanged it
    try
    {
        var (status, body) = Send(Form(AuthHost + "/oauth2/token", new()
        {
            ["grant_type"] = "refresh_token", ["client_id"] = ClientId, ["refresh_token"] = refresh,
        }), deadline);
        if (status == 200) { Store(body, null); return ("refreshed", null); }
        if (Text(body, "error") != "invalid_grant") return ("failed", Sentence(body, status));
        if (Secrets.Get("refresh") != refresh) return ("refreshed", null);   //a login landed meanwhile, and it stays
        Secrets.RemoveAll();
        return ("dead", null);
    }
    catch (TimeoutException) { return ("failed", "the login refresh did not answer in time"); }
    catch (HttpRequestException ex) { return ("failed", ex.Message); }
}, () => ("busy", null));

//the bearer, refreshed first when it is near expiry, and the current one while it is still valid when the refresh fails
IReadOnlyDictionary<string, string> Headers(DateTime deadline)
{
    var access = Secrets.Get("access");
    if (access is null || Secrets.Get("refresh") is null) throw new Exception("not logged in");
    var expires = Expiry();
    if (expires - DateTimeOffset.UtcNow < skew)
    {
        var (kind, why) = Refresh(access, deadline);
        if (kind == "dead") throw new Exception("the login expired");
        if (kind == "refreshed") access = Secrets.Get("access") ?? throw new Exception("not logged in");
        else if (expires <= DateTimeOffset.UtcNow)
            throw new Exception(kind == "busy" ? "another gatto session is refreshing the login; try again" : kind == "none" ? "not logged in" : why);
    }
    lastBearer = access;
    var version = Version();
    return new Dictionary<string, string>
    {
        ["Authorization"] = "Bearer " + access,
        ["x-grok-client-version"] = version,
        ["x-grok-client-identifier"] = "grok-shell",
        ["x-xai-token-auth"] = "xai-grok-cli",
        ["User-Agent"] = $"grok-shell/{version} ({Platform()})",
    };
}

//the machine as the grok cli names the one it was built for, its system and architecture in rust's spelling
string Platform()
{
    var os = OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "macos" : OperatingSystem.IsLinux() ? "linux"
        : OperatingSystem.IsFreeBSD() ? "freebsd" : "unknown";
    var arch = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture switch
    {
        System.Runtime.InteropServices.Architecture.X64 => "x86_64",
        System.Runtime.InteropServices.Architecture.Arm64 => "aarch64",
        System.Runtime.InteropServices.Architecture.X86 => "x86",
        System.Runtime.InteropServices.Architecture.Arm => "arm",
        var other => other.ToString().ToLowerInvariant(),
    };
    return os + "; " + arch;
}

string Version()
{
    try { return Settings.Get<string>("version") is { } v && versionRx.IsMatch(v) ? v : FallbackVersion; }
    catch (Exception) { return FallbackVersion; }   //a companion value of the wrong type is the fallback, never a failed request
}

//the live floor, stored when it reads as a version, null when the page fails
string ReadStable(DateTime deadline)
{
    try
    {
        var left = deadline - DateTime.UtcNow;
        if (left <= TimeSpan.Zero) return null;
        using var cts = new CancellationTokenSource(left);
        using var resp = http.Send(new HttpRequestMessage(HttpMethod.Get, StableUrl), cts.Token);
        if (!resp.IsSuccessStatusCode) return null;
        using var reader = new System.IO.StreamReader(resp.Content.ReadAsStream(cts.Token));
        var v = reader.ReadToEnd().Trim();
        if (!versionRx.IsMatch(v)) return null;
        if (v != Version()) Settings.Set("version", v);   //the companion file also holds the saved defaults, so an unchanged floor is never rewritten under them
        return v;
    }
    catch (Exception) { return null; }   //the stored or pinned version stays
}

//once per process, in the background of the first login or list read, never at load
Task versionRead = null;
var versionGate = new object();
void StartVersionRead()
{
    lock (versionGate) versionRead ??= Task.Run(() => ReadStable(DateTime.UtcNow + TimeSpan.FromSeconds(5)));
}

//the account the id token names, else its subject, else plain words: a label, never an authority, so no signature is checked
string Label(JsonElement token)
{
    try
    {
        var part = Text(token, "id_token").Split('.')[1].Replace('-', '+').Replace('_', '/');
        var claims = JsonDocument.Parse(Convert.FromBase64String(part.PadRight(part.Length + (4 - part.Length % 4) % 4, '='))).RootElement;
        foreach (var claim in new[] { "email", "sub" })
            if (Text(claims, claim) is { } v && new string(v.Where(c => !char.IsControl(c)).ToArray()).Trim() is { Length: > 0 } clean) return clean;
    }
    catch (Exception) { }   //no id token, or one that does not read, falls to the plain words
    return "your X account";
}

async Task<(int Status, JsonElement Body)> PostAsync(string url, Dictionary<string, string> fields, CancellationToken ct)
{
    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
    cts.CancelAfter(TimeSpan.FromSeconds(5));
    try
    {
        using var resp = await http.SendAsync(Form(url, fields), cts.Token);
        return ((int)resp.StatusCode, Parse(await resp.Content.ReadAsStringAsync(cts.Token)));
    }
    catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new Exception("the login server did not answer in time"); }
}

async Task<string> Login(LoginScreen screen, CancellationToken ct)
{
    StartVersionRead();
    var (status, device) = await PostAsync(AuthHost + "/oauth2/device/code", new()
    {
        ["client_id"] = ClientId, ["scope"] = Scope, ["referrer"] = "gatto",
    }, ct);
    if (status != 200) throw new Exception(Sentence(device, status));
    //both pages must be web addresses, since the browser opener starts what it is handed
    bool Web(string page) => Uri.TryCreate(page, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps;
    var uri = Text(device, "verification_uri") is { } shown && Web(shown) ? shown : throw new Exception("the login server answered no page to open");
    var complete = Text(device, "verification_uri_complete");
    if (complete is not null && !Web(complete)) throw new Exception("the login server answered no page to open");
    screen.Say($"open {uri} and enter {Text(device, "user_code")}");
    screen.Open(complete ?? uri);
    var interval = Math.Max(1, device.TryGetProperty("interval", out var iv) && iv.TryGetInt32(out var i) ? i : 5);   //a server's zero would poll as fast as it answers
    var until = DateTime.UtcNow.AddSeconds(device.TryGetProperty("expires_in", out var ex) && ex.TryGetInt32(out var x) ? x : 1800);
    while (true)
    {
        await Task.Delay(TimeSpan.FromSeconds(interval), ct);
        if (DateTime.UtcNow > until) throw new Exception("the code expired; run the login again");
        var (tokenStatus, token) = await PostAsync(AuthHost + "/oauth2/token", new()
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code", ["client_id"] = ClientId, ["device_code"] = Text(device, "device_code"),
        }, ct);
        if (tokenStatus == 200)
        {
            var label = Label(token);
            //under the refresh lock, so a refresh in flight elsewhere cannot remove what this login stores
            await Task.Run(() => Locked(DateTime.UtcNow + TimeSpan.FromSeconds(5), () => { Store(token, label); return true; }, () => { Store(token, label); return false; }));
            return label;
        }
        var error = Text(token, "error");
        if (error == "authorization_pending") continue;
        if (error == "slow_down") { interval += 5; continue; }
        throw new Exception(Sentence(token, tokenStatus));
    }
}

//one read of the proxy with the bearer, under what is left of the caller's deadline
(int Status, JsonElement Body) Read(string path, DateTime deadline)
{
    var req = new HttpRequestMessage(HttpMethod.Get, ProxyHost + path);
    foreach (var (name, value) in Headers(deadline)) req.Headers.TryAddWithoutValidation(name, value);
    return Send(req, deadline);
}

int? Whole(JsonElement e, string key) =>
    e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n) ? n : null;

//the live list, each listed id offered as listed, a field the provider left out left null, and a refused bearer refreshed once
ModelCatalogue Catalogue(DateTime deadline)
{
    StartVersionRead();
    try
    {
        var (status, body) = Read("/v1/models", deadline);
        if (status == 401)
        {
            var (kind, why) = Refresh(lastBearer, deadline);
            if (kind == "dead") throw new Exception("the login expired");
            if (kind != "refreshed") throw new Exception(kind == "busy" ? "another gatto session is refreshing the login; try again" : why ?? "not logged in");
            (status, body) = Read("/v1/models", deadline);
        }
        if (status != 200) throw new Exception(Sentence(body, status));
        var entries = new List<ModelEntry>();
        if (body.ValueKind == JsonValueKind.Object && body.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array)
            foreach (var m in data.EnumerateArray())
            {
                if (Text(m, "id") is not { Length: > 0 } id) continue;
                List<string> efforts = null;
                string chosen = null;
                if (m.TryGetProperty("reasoning_efforts", out var levels) && levels.ValueKind == JsonValueKind.Array)
                    foreach (var level in levels.EnumerateArray())
                        if (Text(level, "value") is { } value)
                        {
                            (efforts ??= new()).Add(value);
                            if (level.TryGetProperty("default", out var d) && d.ValueKind == JsonValueKind.True) chosen = value;
                        }
                List<int> windows = null;
                if (m.TryGetProperty("context_windows", out var sizes) && sizes.ValueKind == JsonValueKind.Array)
                    foreach (var size in sizes.EnumerateArray())
                        if (size.ValueKind == JsonValueKind.Number && size.TryGetInt32(out var w)) (windows ??= new()).Add(w);
                entries.Add(new ModelEntry(id, Efforts: efforts, DefaultEffort: chosen ?? Text(m, "reasoning_effort"), Windows: windows, DefaultWindow: windows is not null && windows.Contains(Window) ? Window : Whole(m, "context_window")));
            }
        return new ModelCatalogue(entries);
    }
    catch (TimeoutException) { throw new Exception("the model list did not answer in time"); }
}

//426 reads the live floor and resends only when it moved, 401 refreshes against the bearer the provider refused, and an empty store answers false so core's login runs
bool Retry(int status, DateTime deadline)
{
    if (status == 426)
    {
        var before = Version();
        return ReadStable(deadline) is { } now && now != before;
    }
    if (status != 401 || Secrets.Get("refresh") is null) return false;
    return Refresh(lastBearer, deadline).Kind == "refreshed";
}

//the week first, so it is the footer's, then the tier and the month when they hold something. the week read is required, the other two fail into fewer rows
async Task<IReadOnlyList<Allowance>> Usage()
{
    var until = DateTime.UtcNow + TimeSpan.FromSeconds(5);
    var credits = Task.Run(() => Read("/v1/billing?format=credits", until));
    var settings = Task.Run(() => Read("/v1/settings", until));
    var billing = Task.Run(() => Read("/v1/billing", until));
    (int Status, JsonElement Body) week;
    try { week = await credits; }
    catch (TimeoutException) { throw new Exception("the allowance did not answer in time"); }
    if (week.Status != 200) throw new Exception(Sentence(week.Body, week.Status));
    var config = week.Body.ValueKind == JsonValueKind.Object && week.Body.TryGetProperty("config", out var c) ? c : default;
    double? Percent(JsonElement e) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty("creditUsagePercent", out var p) && p.ValueKind == JsonValueKind.Number ? p.GetDouble() : null;
    DateTimeOffset? At(string text) =>
        DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var at) ? at : null;
    var used = Percent(week.Body) ?? Percent(config);
    var period = config.ValueKind == JsonValueKind.Object && config.TryGetProperty("currentPeriod", out var cp) ? cp : default;
    var rows = new List<Allowance>
    {
        new("weekly", AllowanceShape.Percent, UsedPercent: used is { } u ? (int)Math.Round(u) : null, ResetAt: At(Text(period, "end")) ?? At(Text(week.Body, "resetTime"))),
    };
    try
    {
        var (status, body) = await settings;
        if (status == 200 && Text(body, "subscription_tier_display") is { } tier && tier.Trim().Length > 0) rows.Add(new Allowance(tier.Trim(), AllowanceShape.Label));
    }
    catch (Exception) { }   //the tier is a row of its own, and a failed read is one row fewer
    try
    {
        var (status, body) = await billing;
        var month = body.ValueKind == JsonValueKind.Object && body.TryGetProperty("config", out var mc) ? mc : default;
        long? Val(string key) => month.ValueKind == JsonValueKind.Object && month.TryGetProperty(key, out var o) && o.ValueKind == JsonValueKind.Object
            && o.TryGetProperty("val", out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;
        if (status == 200 && Val("monthlyLimit") is > 0 and var limit) rows.Add(new Allowance("month", AllowanceShape.UsedOfTotal, Used: Val("used"), Total: limit));
    }
    catch (Exception) { }   //the monthly figures are a row of their own, and a failed read is one row fewer
    return rows;
}

Gatto.Endpoint("grok", ProxyHost, context: Window,
    thinking: "{\"none\":null,\"low\":{\"reasoning_effort\":\"low\"},\"medium\":{\"reasoning_effort\":\"medium\"},\"high\":{\"reasoning_effort\":\"high\"},\"xhigh\":{\"reasoning_effort\":\"xhigh\"}}",
    models: new[] { "grok-4.7", "grok-4.7-build-fast", "grok-4.6" },
    headers: ct => Task.Run(() =>
    {
        try { return Headers(DateTime.UtcNow + TimeSpan.FromSeconds(8)); }
        catch (Exception e) { throw new Exception("grok: " + e.Message); }   //the turn's error row names no endpoint of its own
    }),
    login: Login,
    loggedIn: () => Secrets.Get("refresh") is not null,
    logout: () => Secrets.RemoveAll(),
    retry: (status, body, ct) => Task.Run(() => Retry(status, DateTime.UtcNow + TimeSpan.FromSeconds(8))),
    catalogue: ct => Task.Run(() => Catalogue(DateTime.UtcNow + TimeSpan.FromSeconds(9))),
    //no cost reader: the proxy prices every answer, but a subscription is never charged that amount, so gatto shows none
    usage: ct => Usage());
