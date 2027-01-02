package files

import (
	"regexp"
	"slices"
)

// Pattern is one signal: an entry point (untrusted input arrives) or a sink
// (where it hurts). It matches the file's content, or its path when OnPath.
// A cheap heuristic over text, no parser: it may miss and it may overreach.
// For server code it only decides the scan order. Client code without a sink is
// not read at all (File.Quiet): a sink missing here is a flaw never found.
type Pattern struct {
	Name   string
	Re     *regexp.Regexp
	OnPath bool
}

func content(name, re string) Pattern { return Pattern{Name: name, Re: regexp.MustCompile(re)} }
func onPath(name, re string) Pattern {
	return Pattern{Name: name, Re: regexp.MustCompile(re), OnPath: true}
}

// sqlVerb starts a string literal holding SQL.
const sqlVerb = `(?i:select\s|insert\s+into|update\s+\w+\s+set|delete\s+from)`

// EntryPatterns are per ecosystem: where untrusted input enters.
var EntryPatterns = map[Ecosystem][]Pattern{
	Java: {
		content("spring-controller", `@(?:Rest)?Controller\b`),
		content("spring-mapping", `@(?:Request|Get|Post|Put|Delete|Patch)Mapping\b`),
		content("servlet", `@WebServlet\b|extends\s+HttpServlet\b`),
		content("jaxrs-path", `@Path\s*\(`),
		content("message-listener", `@(?:Kafka|Jms|Rabbit|Sqs)Listener\b|@MessageMapping\b`),
		content("jsp-request", `request\.getParameter\s*\(`),
	},
	Go: {
		content("net-http-handle", `\bhttp\.Handle(?:Func)?\s*\(|\.HandleFunc\s*\(\s*"`),
		content("router-route", `\.(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any|Get|Post|Put|Delete|Patch|Head|Options|Handle|Route|Mount|Group|Method|MethodFunc)\s*\(\s*"/`),
		content("handler-signature", `http\.ResponseWriter\s*,\s*\w+\s+\*http\.Request`),
		content("framework-context", `\*gin\.Context\b|\becho\.Context\b|\*fiber\.Ctx\b`),
		content("grpc-server", `\bRegister\w+Server\s*\(`),
	},
	TSJS: {
		content("express-route", `\b\w+\.(?:get|post|put|delete|patch|all|options|head)\s*\(\s*['"\x60]/`),
		content("express-request", `\breq\.(?:body|query|params|headers|cookies|files?)\b`),
		content("nest-controller", `@Controller\s*\(`),
		content("nest-route", `@(?:Get|Post|Put|Delete|Patch|All)\s*\(`),
		content("nest-gateway", `@(?:MessagePattern|EventPattern|SubscribeMessage|WebSocketGateway)\s*\(`),
		content("fastify-koa-route", `\.route\s*\(\s*\{|\bctx\.request\.|\bctx\.params\b`),
		content("serverless-handler", `APIGatewayProxyEvent|exports\.handler\s*=`),
	},
	Angular: {
		content("route-params", `\bActivatedRoute\b|\b(?:paramMap|queryParamMap|queryParams)\b|snapshot\.params\b`),
		content("route-config", `:\s*Routes\s*=|RouterModule\.for(?:Root|Child)\s*\(|provideRouter\s*\(`),
		content("message-listener", `addEventListener\s*\(\s*['"]message['"]|@HostListener\s*\(\s*['"]window:message`),
		onPath("routing-file", `(?:\.routes|-routing\.module|\.routing)\.ts$`),
	},
	React: {
		content("router-params", `\buse(?:Params|SearchParams|Location)\s*\(|\bwindow\.location\b`),
		content("route-config", `createBrowserRouter\s*\(|<Routes?\b`),
		content("dangerous-html", `\bdangerouslySetInnerHTML\b`),
		content("next-server", `getServerSideProps|NextApiRequest|NextRequest|['"]use server['"]|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\b`),
		content("message-listener", `addEventListener\s*\(\s*['"]message['"]`),
		onPath("next-page", `(?:^|/)(?:pages/[^_][^/]*$|pages/.+/[^/]+$|app/(?:.+/)?(?:page|route)\.[jt]sx?$)`),
	},
	Python: {
		content("flask-route", `@\w+\.route\s*\(|\bBlueprint\s*\(`),
		content("fastapi-route", `@\w+\.(?:get|post|put|delete|patch|websocket|api_route)\s*\(|\bAPIRouter\s*\(`),
		content("django-urls", `\burlpatterns\s*=|\bre_path\s*\(`),
		content("django-view", `def\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b|\((?:\w+\.)*(?:View|APIView|ViewSet|ModelViewSet|GenericAPIView|TemplateView|FormView)\)`),
		content("request-data", `\brequest\.(?:GET|POST|args|form|json|data|files|values|query_params|cookies)\b`),
		content("task-or-lambda", `@shared_task\b|@\w+\.task\b|def\s+\w*handler\s*\(\s*event\b`),
		onPath("django-urls-file", `(?:^|/)urls\.py$`),
	},
}

// jsBrowserSinks are shared by the client-side ecosystems.
var jsBrowserSinks = []Pattern{
	content("eval", `\beval\s*\(|\bnew\s+Function\s*\(`),
	content("inner-html", `(?:\.|\[['"])(?:innerHTML|outerHTML)(?:['"]\])?\s*\+?=|\.html\s*\(\s*[^\s)]|insertAdjacentHTML\s*\(|createContextualFragment\s*\(|document\.write(?:ln)?\s*\(|setProperty\s*\([^;]*['"](?:inner|outer)HTML['"]`),
	content("srcdoc", `(?i:\bsrcdoc\b)`),
	content("token-in-storage", `(?:local|session)Storage\.setItem\s*\([^)]*(?i:token|jwt|secret)`),
	// Wider than secret-literal, which only orders server code: typed fields,
	// template strings, any character but a blank, and a header's value.
	content("client-secret", `(?i)`+clientSecretKey+`[\w.-]*["'\x60\]]*\s*[?!]?\s*(?::\s*[\w<>| ]{1,40})?[:=]\s*["'\x60](?:[^\s"'\x60$]|\$[^\s"'\x60{]){6,}["'\x60]`+
		`|`+clientSecretKey+`[\w.-]*["'\x60]\s*,\s*["'\x60][^\s"'\x60]*\d[^\s"'\x60]{5,}["'\x60]|\bbearer\s+[\w.~+/-]{10,}`),
	// Where a credential is put under whatever name: always read.
	onPath("settings-file", `(?:^|/)environments?/[^/]+$|(?:^|/)(?:environment|env|config)[\w.-]*\.[jt]s(?:on)?$`),
}

// clientSinks apply to every client file, pages and JSON included.
var clientSinks = slices.Concat(SinkPatterns[Angular], SinkPatterns[React])

// SinkPatterns are per ecosystem: where untrusted input does damage.
// CommonSinks apply to every file on top.
var SinkPatterns = map[Ecosystem][]Pattern{
	Java: {
		content("sql-concat", `"\s*`+sqlVerb+`[^"]*"\s*\+|create(?:Native)?Query\s*\([^;]*\+|(?:executeQuery|executeUpdate|prepareStatement|addBatch)\s*\([^;]*\+`),
		content("command-exec", `Runtime\.getRuntime\(\)\s*\.exec\s*\(|\bnew\s+ProcessBuilder\s*\(`),
		content("deserialization", `\bObjectInputStream\b|\bXMLDecoder\b|enableDefaultTyping|activateDefaultTyping|new\s+Yaml\s*\(\s*\)`),
		content("xml-parser", `\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\(`),
		content("expression", `\bSpelExpressionParser\b|\bScriptEngineManager\b|\bOgnl\b`),
		content("file-path", `new\s+File(?:InputStream|OutputStream|Reader|Writer)?\s*\([^;]*\+|Paths\.get\s*\([^;]*\+`),
		content("unescaped-template", `th:utext|<%=|\?no_esc\b|escapeXml\s*=\s*"false"`),
		content("tls-off", `X509TrustManager|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(|TrustAllStrategy`),
		content("weak-crypto", `getInstance\s*\(\s*"(?i:md5|sha-?1|des|desede|rc4|aes/ecb[^"]*|aes)"|\bnew\s+Random\s*\(`),
		content("csrf-off", `csrf\(\)\s*\.disable\s*\(|csrf\s*\(\s*\w+\s*->\s*\w+\.disable\s*\(|csrf\s*\(\s*AbstractHttpConfigurer::disable`),
		content("cors-any", `@CrossOrigin\s*\(\s*(?:origins\s*=\s*)?"\*"|allowedOrigins\s*\(\s*"\*"`),
	},
	Go: {
		content("sql-sprintf", "fmt\\.Sprintf\\(\\s*[\"`]\\s*"+sqlVerb+"|\\.(?:Query|QueryRow|Exec)(?:Context)?\\(\\s*(?:ctx\\s*,\\s*)?fmt\\.Sprintf"),
		content("sql-concat", "[\"`]\\s*"+sqlVerb+"[^\"`]*[\"`]\\s*\\+"),
		content("command-exec", `"os/exec"|\bexec\.Command(?:Context)?\s*\(`),
		content("unescaped-template", `"text/template"|\btemplate\.(?:HTML|JS|URL)\s*\(`),
		content("file-path", `http\.ServeFile\s*\(|os\.(?:Open|ReadFile|Create|OpenFile)\s*\([^)]*\+|filepath\.Join\s*\([^)]*\br\.(?:URL|Form)`),
		content("tls-off", `InsecureSkipVerify\s*:\s*true|ssh\.InsecureIgnoreHostKey`),
		content("weak-crypto", `"crypto/(?:md5|sha1|des|rc4)"|"math/rand(?:/v2)?"`),
		content("unsafe", `"unsafe"`),
	},
	TSJS: {
		content("sql-template", "\\b(?:query|execute|raw|\\$queryRawUnsafe|\\$executeRawUnsafe)\\s*\\(\\s*`[^`]*\\$\\{"),
		content("sql-concat", "['\"`]\\s*"+sqlVerb+"[^'\"`]*['\"`]\\s*\\+|\\$(?:query|execute)RawUnsafe\\b|\\bknex\\.raw\\s*\\("),
		content("command-exec", `\bchild_process\b|\bexecSync\s*\(|\bspawn\s*\(`),
		content("eval", `\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.run\w*\s*\(|runIn(?:New|This)Context\s*\(`),
		content("deserialization", `node-serialize|\bunserialize\s*\(|yaml\.load\s*\(`),
		content("file-path", `res\.sendFile\s*\(|res\.download\s*\(|\b(?:fs|path)\.\w+\s*\([^)]*\breq\.`),
		content("reflected-output", `res\.send\s*\([^)]*\breq\.`),
		content("tls-off", `rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED`),
		content("weak-crypto", `createHash\s*\(\s*['"](?:md5|sha1)['"]|\bMath\.random\s*\(`),
		content("jwt-unverified", `\bjwt\.decode\s*\(|algorithms\s*:\s*\[\s*['"]none['"]`),
		content("cors-any", `origin\s*:\s*(?:['"]\*['"]|true\b)`),
	},
	Angular: append([]Pattern{
		content("bypass-sanitizer", `\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\(`),
		content("inner-html-binding", `(?i:\[(?:inner|outer)html\]\s*=|\b(?:bind-)?(?:inner|outer)html\s*=\s*["']|@HostBinding\s*\(\s*['"](?:inner|outer)html)`),
		content("native-element", `\.nativeElement\b`),
	}, jsBrowserSinks...),
	React: append([]Pattern{
		content("dangerous-html", `\bdangerouslySetInnerHTML\b`),
		content("javascript-url", `href\s*=\s*\{?\s*['"\x60]javascript:`),
		// A link or form target that is no literal. src only where a
		// javascript: URL runs: an image's does not.
		content("dynamic-url", `\b(?:href|action|formAction|xlinkHref)\s*=\s*\{\s*(?:[A-Za-z_$(]|\x60\$\{)|\.(?:href|action)\s*=\s*[^=\s'"]|createElement\s*\(\s*['"]a['"]|<(?:iframe|embed|object|frame)\b|setAttribute\s*\(\s*['"](?:href|src|action|formaction)['"]`),
	}, jsBrowserSinks...),
	Python: {
		content("sql-fstring", `\bf["'](?:"")?\s*`+sqlVerb+`|\.execute\s*\(\s*f["']|\.execute\s*\(\s*["'][^"']*["']\s*%|\.execute\s*\([^)]*\.format\s*\(|\btext\s*\(\s*f["']`),
		content("django-raw-sql", `\.(?:raw|extra)\s*\(|\bRawSQL\s*\(|cursor\(\)\s*\.execute\s*\([^)]*\+`),
		content("command-exec", `\bsubprocess\b|\bos\.(?:system|popen|exec\w*)\s*\(|shell\s*=\s*True`),
		content("deserialization", `\bpickle\.loads?\s*\(|\b(?:cPickle|dill|marshal|jsonpickle)\.loads?\s*\(|\bshelve\.open\s*\(|yaml\.(?:load|unsafe_load|full_load)\s*\(`),
		content("eval", `\beval\s*\(|\bexec\s*\(`),
		content("unescaped-template", `\|\s*safe\b|\bmark_safe\s*\(|\bMarkup\s*\(|render_template_string\s*\(|\{%\s*autoescape\s+(?:off|false)|autoescape\s*=\s*False`),
		content("file-path", `\bsend_file\s*\(|\bopen\s*\([^)]*request\.`),
		content("ssrf", `requests\.(?:get|post|put|request)\s*\([^)]*request\.`),
		content("tls-off", `verify\s*=\s*False|_create_unverified_context|CERT_NONE`),
		content("weak-crypto", `hashlib\.(?:md5|sha1)\s*\(|\brandom\.(?:random|randint|choice|randrange)\s*\(`),
		content("django-unsafe-settings", `(?m)^DEBUG\s*=\s*True|ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]|CORS_ALLOW_ALL_ORIGINS\s*=\s*True`),
	},
	Other: {
		content("ci-injection", `\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_commit|discussion)\.|\bpull_request_target\b`),
		content("actuator-exposed", `exposure\.include\s*[=:]\s*['"]?\*`),
		content("pipe-to-shell", `curl[^|\n]*\|\s*(?:ba|z)?sh\b|wget[^|\n]*\|\s*(?:ba|z)?sh\b`),
		content("world-writable", `chmod\s+(?:-R\s+)?777\b`),
		// An unquoted value on its own line: properties, YAML, .env. Code
		// assigns variables this way too, so config files only.
		content("secret-config", `(?im)^\s*[\w.-]*`+secretKey+`[\w.-]*\s*[:=]\s*[^\s"'$<{%#;()]{6,}\s*$`),
		content("proxy-config", `\bautoindex\s+on\b|proxy_ssl_verify\s+off\b|add_header\s+Access-Control-Allow-Origin\s+['"]?\*`),
	},
}

// accessCheck names a function that decides on access or handles a token.
const accessCheck = `(?i:\w*(?:authenticat|authori[sz]|(?:require|check|ensure)_?(?:auth|login)|login_?required|(?:has|check|require)_?(?:permission|role|scope)|is_?admin|can_?access|(?:is|check)_?owner)\w*` +
	`|(?:verify|validate|parse|decode|issue|sign|create|refresh)_?\w*token(?:_?(?:claims|signature))?)`

// Shared by the JavaScript ecosystems.
var (
	jsServerAuth  = content("server-auth-library", `['"](?:jsonwebtoken|jose|passport(?:-[\w-]+)?|openid-client|next-auth|express-jwt|express-session|iron-session|bcrypt(?:js)?|argon2|casbin|@casl/ability|@nestjs/(?:jwt|passport))['"]`)
	jsAccessCheck = content("access-check", `\b(?:function|const|async)\s+`+accessCheck+`\s*[=(:]`)
)

// AuthPatterns are per ecosystem: where it is decided who somebody is and what
// they may do. Tokens, OIDC, sessions, passwords, rights.
var AuthPatterns = map[Ecosystem][]Pattern{
	Java: {
		content("security-config", `\bSecurityFilterChain\b|@Enable(?:Web|Method|GlobalMethod|WebFlux)Security\b|\bWebSecurityConfigurerAdapter\b`),
		content("auth-extension", `(?:\bimplements|\bextends|:)\s[^{;]*\b(?:AuthenticationProvider|AuthenticationManager|UserDetailsService|OncePerRequestFilter|PermissionEvaluator|AuthorizationManager|AccessDecisionVoter|HandlerInterceptor|ContainerRequestFilter)\b`),
		content("token", `\b(?:Jwts|JwtDecoder|NimbusJwtDecoder|JwtParser|JWTVerifier|SignedJWT|JwtAuthenticationConverter)\b`),
		content("oidc", `\b(?:OAuth2\w+|Oidc\w+|ClientRegistration\w*)\b`),
		content("rights", `\bSecurityContextHolder\b|\bhasPermission\s*\(|\bisUserInRole\s*\(|\bgetAuthorities\s*\(`),
		content("password", `\b\w*PasswordEncoder\b`),
	},
	Go: {
		content("auth-library", `"[^"\n]*(?:/jwt(?:/v\d+)?|/go-jose(?:/v\d+)?(?:/jwt)?|/go-oidc(?:/v\d+)?(?:/oidc)?|/x/oauth2|/jwx(?:/v\d+)?/\w+|/casbin(?:/v\d+)?|/x/crypto/(?:bcrypt|argon2|scrypt))"`),
		content("credential-read", `\.Get\s*\(\s*"Authorization"\s*\)|\.BasicAuth\s*\(\s*\)`),
		content("access-check", `\bfunc\s+(?:\([^)]*\)\s*)?`+accessCheck+`\s*[\[(]`),
	},
	TSJS: {
		jsServerAuth,
		content("guard", `\bimplements\s[^{]*\bCanActivate\b`),
		jsAccessCheck,
	},
	Angular: {
		content("guard", `\bCanActivate(?:Fn|Child|ChildFn)?\b|\bHttpInterceptor(?:Fn)?\b`),
		content("auth-library", `['"](?:angular-oauth2-oidc|angular-auth-oidc-client|keycloak-(?:js|angular)|oidc-client(?:-ts)?|@azure/msal-\w+)['"]`),
		jsAccessCheck,
	},
	// Next.js checks sessions on the server, in files that count as React.
	React: {
		jsServerAuth,
		jsAccessCheck,
		// Not the hook packages (next-auth/react, @auth0/auth0-react): every
		// component that shows the user's name imports one.
		content("auth-library", `['"](?:keycloak-js|oidc-client(?:-ts)?|next-auth/(?:jwt|middleware|providers/\w+)|@auth0/(?:nextjs-auth0|auth0-spa-js)|@azure/msal-(?:browser|node))['"]`),
	},
	Python: {
		content("auth-library", `(?m)^[ \t]*(?:import|from)[ \t]+(?:jwt|jose|authlib|oauthlib|passlib|bcrypt|argon2|flask_login|flask_jwt_extended|itsdangerous|casbin)\b`),
		content("fastapi-security", `\b(?:OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|OpenIdConnect|HTTPBearer|HTTPBasic|APIKeyHeader|SecurityScopes)\b`),
		content("django-extension", `\((?:\w+\.)*(?:BasePermission|BaseAuthentication|ModelBackend|BaseBackend)\)`),
		content("access-check", `\bdef\s+`+accessCheck+`\s*\(`),
	},
	Other: {
		content("oidc-config", `\b(?:issuer-uri|jwk-set-uri|client-registration|oidc[_-]issuer)\b`),
	},
}

// CommonSinks are secrets and keys in any file.
var CommonSinks = []Pattern{
	content("private-key", `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`),
	content("cloud-token", `\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}\b`),
	content("jwt", `\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]+`),
	content("basic-auth", `['"\x60](?i:basic)\s+[A-Za-z0-9+/]{12,}={0,2}['"\x60]`),
	content("url-credentials", `://[^\s/:@'"<>{}$]+:[^\s/@'"<>{}$%]{3,}@`),
	content("secret-literal", `(?i)[\w.-]*`+secretKey+`[\w.-]*["']?\s*[:=]\s*["'][^"'\s$<{%]{6,}["']`),
}

// secretKey names a key whose value is a credential.
const secretKey = `(?:password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token)`

const clientSecretKey = `(?:password|passwd|pwd|secret|credential|token|api[_-]?key|access[_-]?key|private[_-]?key)`

// signals reports whether a file is an entry point and whether it has a sink.
func signals(eco Ecosystem, p string, body []byte) (entry, sink bool) {
	entry = anyMatch(EntryPatterns[eco], p, body)
	sink = anyMatch(SinkPatterns[eco], p, body) || anyMatch(CommonSinks, p, body)
	return entry, sink
}

func anyMatch(ps []Pattern, p string, body []byte) bool {
	for _, pt := range ps {
		if pt.OnPath && pt.Re.MatchString(p) || !pt.OnPath && pt.Re.Match(body) {
			return true
		}
	}
	return false
}
