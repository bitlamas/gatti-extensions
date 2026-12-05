//chatgpt on the user's own account through the codex backend: gatto -e openai, a device code the first time
using System.Net.Http;

const string ClientId = "app_EMoamEEZ73f0CkXaXp7hrann";   //the codex cli's public client id
const string Issuer = "https://auth.openai.com";
const string Backend = "https://chatgpt.com/backend-api";
const string Originator = "codex_cli_rs";
const string FallbackVersion = "0.172.0";   //the codex release measured when this was written
var skew = TimeSpan.FromMinutes(2);
var versionRx = new System.Text.RegularExpressions.Regex(@"^\d+\.\d+\.\d+(-[\w.]+)?$");

//one client for every call, untimed, each call holding its own deadline
var http = new HttpClient { Timeout = Timeout.InfiniteTimeSpan };

//the bearer last handed to core, which a 401 names as the refused one
string lastBearer = null;

//one lock per secrets file across every gatto process of this user, so a rotated refresh token is presented once
var readable = string.Concat(Secrets.Path.ToLowerInvariant().Select(c => char.IsLetterOrDigit(c) ? c : '_'));
var lockName = "gatto-openai-" + (readable.Length <= 200 ? readable
    : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(readable))));   //a lock name stops near 260 characters, so a deep home is named by its hash

JsonElement Parse(string text)
{
    try { return JsonDocument.Parse(text).RootElement.Clone(); }
    catch (JsonException) { return default; }
}

string Text(JsonElement e, string key) =>
    e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : null;

JsonElement Member(JsonElement e, string key) =>
    e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) ? v : default;

//the provider's own sentence for a refusal and never its body, which can hold the account
string Sentence(JsonElement body, int status) =>
    Text(body, "error_description") ?? Text(Member(body, "error"), "message") ?? Text(body, "error") ?? Text(body, "message") ?? Text(body, "detail")
    ?? $"the provider answered {status}";

//the codex version the requests name: one the user writes as version in the companion file, the measured release otherwise
string Version()
{
    try { return Settings.Get<string>("version") is { } v && versionRx.IsMatch(v) ? v : FallbackVersion; }
    catch (Exception) { return FallbackVersion; }   //a companion value of the wrong type is the fallback, never a failed request
}

//every request names the client the provider expects, the login's calls included
HttpRequestMessage Stamped(HttpRequestMessage req)
{
    req.Headers.TryAddWithoutValidation("User-Agent", $"codex_cli_rs/{Version()}");
    req.Headers.TryAddWithoutValidation("originator", Originator);
    return req;
}

//a json post with the bare media type the provider was measured with
HttpRequestMessage Json(string url, object body)
{
    var content = new StringContent(JsonSerializer.Serialize(body));
    content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
    return Stamped(new HttpRequestMessage(HttpMethod.Post, url) { Content = content });
}

HttpRequestMessage Form(string url, Dictionary<string, string> fields) =>
    Stamped(new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(fields) });

//a synchronous call under what is left of the caller's deadline, with whether the answer was json at all
(int Status, JsonElement Body, bool IsJson) Send(HttpRequestMessage req, DateTime deadline)
{
    var left = deadline - DateTime.UtcNow;
    if (left <= TimeSpan.Zero) throw new TimeoutException();
    using var cts = new CancellationTokenSource(left);
    try
    {
        using var resp = http.Send(req, cts.Token);
        using var reader = new System.IO.StreamReader(resp.Content.ReadAsStream(cts.Token));
        var body = Parse(reader.ReadToEnd());
        return ((int)resp.StatusCode, body, body.ValueKind != JsonValueKind.Undefined);
    }
    catch (OperationCanceledException) { throw new TimeoutException(); }
}

async Task<(int Status, JsonElement Body, bool IsJson)> SendAsync(HttpRequestMessage req, CancellationToken ct)
{
    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
    cts.CancelAfter(TimeSpan.FromSeconds(5));
    try
    {
        using var resp = await http.SendAsync(req, cts.Token);
        var body = Parse(await resp.Content.ReadAsStringAsync(cts.Token));
        return ((int)resp.StatusCode, body, body.ValueKind != JsonValueKind.Undefined);
    }
    catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new Exception("the login server did not answer in time"); }
}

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

//the account id and the plan the id token names, read for those two claims only and never kept whole, null when it does not read
(string Account, string Plan)? Claims(JsonElement token)
{
    try
    {
        var part = Text(token, "id_token").Split('.')[1].Replace('-', '+').Replace('_', '/');
        var claims = JsonDocument.Parse(Convert.FromBase64String(part.PadRight(part.Length + (4 - part.Length % 4) % 4, '='))).RootElement;
        var auth = Member(claims, "https://api.openai.com/auth");
        return (Text(auth, "chatgpt_account_id"), Text(auth, "chatgpt_plan_type"));
    }
    catch (Exception) { return null; }   //no id token, or one that does not read
}

DateTimeOffset Expiry() =>
    DateTimeOffset.TryParse(Secrets.Get("expires"), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var at)
        ? at : DateTimeOffset.MinValue;

//the tokens and the claims in one write, the claims only when the id token read, and a refresh that names no new refresh token keeps the one it spent
Dictionary<string, string> Values(JsonElement token, (string Account, string Plan)? claims, string kept = null)
{
    var values = new Dictionary<string, string>
    {
        ["access"] = Text(token, "access_token") ?? throw new Exception("the login answered no token"),
        ["refresh"] = Text(token, "refresh_token") ?? kept ?? throw new Exception("the login answered no token"),
        ["expires"] = DateTimeOffset.UtcNow.AddSeconds(token.TryGetProperty("expires_in", out var e) && e.TryGetInt32(out var s) ? s : 3600).ToString("o"),
    };
    if (claims is { Account: { Length: > 0 } account }) values["account_id"] = account;
    if (claims is { Plan: { Length: > 0 } plan }) values["plan"] = plan;
    return values;
}

//the refresh is dead on a 401 or on one of the codes the provider uses for a spent, expired or revoked token
bool Dead(int status, JsonElement body)
{
    if (status == 401) return true;
    var error = Member(body, "error");
    var code = error.ValueKind == JsonValueKind.String ? error.GetString() : Text(error, "code");
    return code is "invalid_grant" or "refresh_token_expired" or "refresh_token_reused" or "refresh_token_invalidated";
}

//refreshed, none (no refresh token), dead (the provider refused it and the secrets are gone), busy (another session holds the lock) or failed
(string Kind, string Why) Refresh(string held, DateTime deadline) => Locked(deadline, () =>
{
    var refresh = Secrets.Get("refresh");
    if (refresh is null) return ("none", null);
    if (held is not null && Secrets.Get("access") != held) return ("refreshed", null);   //another session already exchanged it
    try
    {
        var (status, body, _) = Send(Json(Issuer + "/oauth/token", new { client_id = ClientId, grant_type = "refresh_token", refresh_token = refresh }), deadline);
        if (status == 200)
        {
            if (Text(body, "access_token") is null) return ("failed", "the login refresh answered no token");
            Secrets.Set(Values(body, Claims(body), refresh));
            return ("refreshed", null);
        }
        if (!Dead(status, body)) return ("failed", Sentence(body, status));
        if (Secrets.Get("refresh") != refresh) return ("refreshed", null);   //a login landed meanwhile, and it stays
        Secrets.RemoveAll();
        return ("dead", null);
    }
    catch (TimeoutException) { return ("failed", "the login refresh did not answer in time"); }
    catch (HttpRequestException ex) { return ("failed", ex.Message); }
}, () => ("busy", null));

//the bearer and the account, refreshed first when the bearer is near expiry, and the current one while it is still valid when the refresh fails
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
    var account = Secrets.Get("account_id") ?? throw new Exception("not logged in");
    lastBearer = access;
    return new Dictionary<string, string>
    {
        ["Authorization"] = "Bearer " + access,
        ["chatgpt-account-id"] = account,
        ["originator"] = Originator,
        ["User-Agent"] = $"codex_cli_rs/{Version()}",
    };
}

//a number the provider sent as a number or as text, null otherwise
long? Number(JsonElement e, string key)
{
    var v = Member(e, key);
    if (v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var d)) return (long)Math.Round(d);
    if (v.ValueKind == JsonValueKind.String && double.TryParse(v.GetString(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var p)) return (long)Math.Round(p);
    return null;
}

DateTimeOffset? When(JsonElement e)
{
    var invariant = System.Globalization.CultureInfo.InvariantCulture;
    //a time with no offset is the provider's utc, never this machine's zone
    if (e.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(e.GetString(), invariant,
        System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var at)) return at;
    var seconds = e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out var n) ? n
        : e.ValueKind == JsonValueKind.String && long.TryParse(e.GetString(), System.Globalization.NumberStyles.Integer, invariant, out var m) ? m : (long?)null;
    try { return seconds is { } s ? DateTimeOffset.FromUnixTimeSeconds(s) : null; }
    catch (ArgumentOutOfRangeException) { return null; }
}

async Task<string> Login(LoginScreen screen, CancellationToken ct)
{
    var (status, code, _) = await SendAsync(Json(Issuer + "/api/accounts/deviceauth/usercode", new { client_id = ClientId }), ct);
    if (status != 200) throw new Exception(Sentence(code, status));
    var deviceAuth = Text(code, "device_auth_id");
    var userCode = Text(code, "user_code") ?? Text(code, "usercode");
    if (deviceAuth is null || userCode is null) throw new Exception("the login answered no code");
    var page = Issuer + "/codex/device";
    screen.Say($"open {page} and enter {userCode}");
    screen.Open(page);
    var interval = (int)Math.Max(1, Number(code, "interval") ?? 5);   //a server's zero would poll as fast as it answers
    var until = When(Member(code, "expires_at"))?.UtcDateTime ?? DateTime.UtcNow.AddMinutes(15);
    JsonElement grant;
    while (true)
    {
        await Task.Delay(TimeSpan.FromSeconds(interval), ct);
        if (DateTime.UtcNow > until) throw new Exception("the code expired; run the login again");
        var (pollStatus, poll, isJson) = await SendAsync(Json(Issuer + "/api/accounts/deviceauth/token", new { device_auth_id = deviceAuth, user_code = userCode }), ct);
        if (pollStatus == 200) { grant = poll; break; }
        if (pollStatus is 403 or 404 && isJson) continue;   //still waiting for the approval, and a page that is not json is a refusal
        throw new Exception(Sentence(poll, pollStatus));
    }
    var (tokenStatus, token, _) = await SendAsync(Form(Issuer + "/oauth/token", new()
    {
        ["grant_type"] = "authorization_code", ["code"] = Text(grant, "authorization_code") ?? "",
        ["redirect_uri"] = Issuer + "/deviceauth/callback", ["client_id"] = ClientId, ["code_verifier"] = Text(grant, "code_verifier") ?? "",
    }), ct);
    if (tokenStatus != 200) throw new Exception(Sentence(token, tokenStatus));
    var claims = Claims(token);
    if (claims is not { Account: { Length: > 0 } }) throw new Exception("the login answered no account id");
    var values = Values(token, claims);
    //under the refresh lock, so a refresh in flight elsewhere cannot remove what this login stores
    await Task.Run(() => Locked(DateTime.UtcNow + TimeSpan.FromSeconds(5), () => { Secrets.Set(values); return true; }, () => { Secrets.Set(values); return false; }));
    return claims?.Plan is { Length: > 0 } plan ? $"ChatGPT {plan}" : "your ChatGPT account";
}

//one read of the backend with the bearer, under what is left of the caller's deadline
(int Status, JsonElement Body, bool IsJson) Read(string url, DateTime deadline)
{
    var req = new HttpRequestMessage(HttpMethod.Get, url);
    foreach (var (name, value) in Headers(deadline)) req.Headers.TryAddWithoutValidation(name, value);
    return Send(req, deadline);
}

//the listed models in the provider's order, each with the efforts it offers, and a refused bearer refreshed once
ModelCatalogue Catalogue(DateTime deadline)
{
    var url = Backend + "/codex/models?client_version=" + Uri.EscapeDataString(Version());
    try
    {
        var (status, body, _) = Read(url, deadline);
        if (status == 401)
        {
            var (kind, why) = Refresh(lastBearer, deadline);
            if (kind == "dead") throw new Exception("the login expired");
            if (kind != "refreshed") throw new Exception(kind == "busy" ? "another gatto session is refreshing the login; try again" : why ?? "not logged in");
            (status, body, _) = Read(url, deadline);
        }
        if (status != 200) throw new Exception(Sentence(body, status));
        var listed = new List<(long Priority, int Seen, ModelEntry Entry)>();
        var models = Member(body, "models");
        if (models.ValueKind == JsonValueKind.Array)
            foreach (var m in models.EnumerateArray())
            {
                if (Text(m, "slug") is not { Length: > 0 } slug || Text(m, "visibility") != "list") continue;
                List<string> efforts = null;
                var levels = Member(m, "supported_reasoning_levels");
                if (levels.ValueKind == JsonValueKind.Array)
                    foreach (var level in levels.EnumerateArray())
                        if (Text(level, "effort") is { } effort) (efforts ??= new()).Add(effort);
                var window = Number(m, "context_window") is { } w and > 0 and <= int.MaxValue ? (int?)w : null;
                listed.Add((Number(m, "priority") ?? long.MaxValue, listed.Count,
                    new ModelEntry(slug, Efforts: efforts, DefaultEffort: Text(m, "default_reasoning_level"), Windows: window is { } one ? new List<int> { one } : null, DefaultWindow: window)));
            }
        return new ModelCatalogue([.. listed.OrderBy(x => x.Priority).ThenBy(x => x.Seen).Select(x => x.Entry)]);
    }
    catch (TimeoutException) { throw new Exception("the model list did not answer in time"); }
}

//401 refreshes against the bearer the provider refused, and an empty store answers false so core's login runs
bool Retry(int status, DateTime deadline)
{
    if (status != 401 || Secrets.Get("refresh") is null) return false;
    return Refresh(lastBearer, deadline).Kind == "refreshed";
}

//the seconds before each resend, short first because a quick second try often answers, then a minute while it stays busy
var waits = new[] { 5, 10, 20, 30, 60, 60, 60, 60, 60, 60 };

//what the provider failed itself, as opposed to a limit, a login or a request it refused. a stream that stopped has no body
bool Passing(string body)
{
    if (body.Length == 0) return true;
    var root = Parse(body);
    var error = Member(root, "error") is { ValueKind: JsonValueKind.Object } held ? held : root;
    return Text(error, "code") is "server_is_overloaded" or "server_error"
        || (Text(error, "message") ?? "").Contains("You can retry", StringComparison.OrdinalIgnoreCase);
}

Resend Again(int status, string body, int tried)
{
    if (tried >= waits.Length) return null;
    if (status is not (500 or 502 or 503 or 504) && !(status == 200 && Passing(body))) return null;
    return new Resend(TimeSpan.FromSeconds(waits[tried]), waits.Length);
}

//a window's name from its length, and a length gatto has no word for in hours
string WindowLabel(long? seconds) => seconds switch
{
    null => "limit",
    2592000 => "month",
    604800 => "week",
    var s => $"{s / 3600}h",
};

//the windows of the rate limit and nothing else of the answer, which also names the account
async Task<IReadOnlyList<Allowance>> Usage()
{
    var until = DateTime.UtcNow + TimeSpan.FromSeconds(5);
    (int Status, JsonElement Body, bool IsJson) answer;
    try { answer = await Task.Run(() => Read(Backend + "/wham/usage", until)); }
    catch (TimeoutException) { throw new Exception("the allowance did not answer in time"); }
    if (answer.Status != 200) throw new Exception(Sentence(answer.Body, answer.Status));
    var limit = Member(answer.Body, "rate_limit");
    var rows = new List<Allowance>();
    foreach (var key in new[] { "primary_window", "secondary_window" })
    {
        var w = Member(limit, key);
        if (w.ValueKind != JsonValueKind.Object) continue;
        var used = Number(w, "used_percent");
        rows.Add(new Allowance(WindowLabel(Number(w, "limit_window_seconds")), AllowanceShape.Percent,
            UsedPercent: used is { } u and >= 0 and <= int.MaxValue ? (int)u : null, ResetAt: When(Member(w, "reset_at"))));
    }
    return rows;
}

Gatto.Endpoint("openai", Backend + "/codex", context: 272000, wire: "responses",
    thinking: "{\"low\":{\"reasoning\":{\"effort\":\"low\",\"summary\":\"auto\"}},\"medium\":{\"reasoning\":{\"effort\":\"medium\",\"summary\":\"auto\"}},\"high\":{\"reasoning\":{\"effort\":\"high\",\"summary\":\"auto\"}},\"xhigh\":{\"reasoning\":{\"effort\":\"xhigh\",\"summary\":\"auto\"}},\"max\":{\"reasoning\":{\"effort\":\"max\",\"summary\":\"auto\"}}}",
    models: new[] { "gpt-6-luna", "gpt-5.6-luna" },
    headers: ct => Task.Run(() =>
    {
        try { return Headers(DateTime.UtcNow + TimeSpan.FromSeconds(8)); }
        catch (Exception e) { throw new Exception("openai: " + e.Message); }   //the turn's error row names no endpoint of its own
    }),
    login: Login,
    loggedIn: () => Secrets.Get("refresh") is not null,
    logout: () => Secrets.RemoveAll(),
    retry: (status, body, ct) => Task.Run(() => Retry(status, DateTime.UtcNow + TimeSpan.FromSeconds(8))),
    resend: Again,
    catalogue: ct => Task.Run(() => Catalogue(DateTime.UtcNow + TimeSpan.FromSeconds(9))),
    //no cost reader: the provider reports none
    usage: ct => Usage());
