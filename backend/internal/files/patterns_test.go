package files

import (
	"testing"
)

// patternSamples holds, per "table/name", one text the pattern must match
// (a path for path patterns) and one it must not. Every pattern of every
// table needs an entry.
var patternSamples = map[string]struct{ pos, neg string }{
	"entry/java/spring-controller": {"@RestController\npublic class UserController {", "public class UserService {"},
	"entry/java/spring-mapping":    {`@GetMapping("/users/{id}")`, `@Autowired`},
	"entry/java/servlet":           {"public class Login extends HttpServlet {", "public class Login {"},
	"entry/java/jaxrs-path":        {`@Path("/users")`, `Path p = Paths.get("x");`},
	"entry/java/message-listener":  {`@KafkaListener(topics = "orders")`, `@Component`},
	"entry/java/jsp-request":       {`<%= request.getParameter("q") %>`, `<p>static</p>`},

	"entry/go/net-http-handle":   {`http.HandleFunc("/login", login)`, `client.Do(req)`},
	"entry/go/router-route":      {`r.Get("/users/{id}", h.get)`, `v := cfg.Get("key")`},
	"entry/go/handler-signature": {"func (h *H) get(w http.ResponseWriter, r *http.Request) {", "func get(ctx context.Context) {"},
	"entry/go/framework-context": {"func list(c *gin.Context) {", "func list(c *Context) {"},
	"entry/go/grpc-server":       {"pb.RegisterUserServiceServer(s, srv)", "pb.NewUserServiceClient(conn)"},
	"entry/tsjs/express-route":   {`app.post('/login', (req, res) => {`, `map.get('key')`},
	"entry/tsjs/express-request": {`const id = req.params.id;`, `const id = request.id;`},
	"entry/tsjs/nest-controller": {`@Controller('users')`, `@Injectable()`},
	"entry/tsjs/nest-route":      {`@Get(':id')`, `get(id) {`},
	"entry/tsjs/nest-gateway":    {`@SubscribeMessage('events')`, `@Module({})`},
	"entry/tsjs/fastify-koa-route": {
		`fastify.route({ method: 'GET', url: '/' })`, `router.navigate(['/'])`,
	},
	"entry/tsjs/serverless-handler": {`exports.handler = async (event) => {`, `module.exports = {}`},
	"entry/angular/route-params":    {`constructor(private route: ActivatedRoute) {}`, `constructor(private http: HttpClient) {}`},
	"entry/angular/route-config":    {`export const routes: Routes = [`, `export const config = {`},
	"entry/angular/message-listener": {
		`window.addEventListener('message', e => this.handle(e))`, `window.addEventListener('resize', f)`,
	},
	"entry/angular/routing-file":   {"src/app/app.routes.ts", "src/app/app.component.ts"},
	"entry/react/router-params":    {`const { id } = useParams();`, `const [x] = useState();`},
	"entry/react/route-config":     {`<Route path="/users/:id" element={<User />} />`, `<Router>`},
	"entry/react/dangerous-html":   {`<div dangerouslySetInnerHTML={{ __html: bio }} />`, `<div>{bio}</div>`},
	"entry/react/next-server":      {`export async function GET(req) {`, `export async function load() {`},
	"entry/react/message-listener": {`addEventListener("message", onMsg)`, `addEventListener("click", f)`},
	"entry/react/next-page":        {"src/pages/users/[id].tsx", "src/pages/_app.tsx"},
	"entry/python/flask-route":     {`@app.route("/login", methods=["POST"])`, `@property`},
	"entry/python/fastapi-route":   {`@router.get("/items/{id}")`, `@dataclass`},
	"entry/python/django-urls":     {`urlpatterns = [`, `patterns = [`},
	"entry/python/django-view":     {"def index(request):", "def index(req_count):"},
	"entry/python/request-data":    {`q = request.args.get("q")`, `q = args.get("q")`},
	"entry/python/task-or-lambda":  {"@shared_task\ndef send():", "@staticmethod\ndef send():"},
	"entry/python/django-urls-file": {
		"proj/urls.py", "proj/views.py",
	},

	"sink/java/sql-concat":         {`String q = "SELECT * FROM users WHERE id = " + id;`, `String q = "SELECT * FROM users WHERE id = ?";`},
	"sink/java/command-exec":       {`Runtime.getRuntime().exec(cmd);`, `Runtime.getRuntime().availableProcessors();`},
	"sink/java/deserialization":    {`new ObjectInputStream(in)`, `new DataInputStream(in)`},
	"sink/java/xml-parser":         {`DocumentBuilderFactory.newInstance()`, `DocumentBuilder b;`},
	"sink/java/expression":         {`new SpelExpressionParser()`, `new StringParser()`},
	"sink/java/file-path":          {`new File(base + name)`, `new File("static.txt")`},
	"sink/java/unescaped-template": {`<p th:utext="${bio}">`, `<p th:text="${bio}">`},
	"sink/java/tls-off":            {`new NoopHostnameVerifier()`, `new DefaultHostnameVerifier()`},
	"sink/java/weak-crypto":        {`MessageDigest.getInstance("MD5")`, `MessageDigest.getInstance("SHA-256")`},
	"sink/java/csrf-off":           {`http.csrf(c -> c.disable())`, `http.csrf(Customizer.withDefaults())`},
	"sink/java/cors-any":           {`@CrossOrigin(origins = "*")`, `@CrossOrigin(origins = "https://a.example")`},

	"sink/go/sql-sprintf":        {"q := fmt.Sprintf(\"SELECT * FROM t WHERE id = %s\", id)", `q := fmt.Sprintf("hello %s", id)`},
	"sink/go/sql-concat":         {`db.Query("DELETE FROM t WHERE id = " + id)`, `db.Query("DELETE FROM t WHERE id = ?", id)`},
	"sink/go/command-exec":       {`cmd := exec.Command("sh", "-c", s)`, `cmd := command("x")`},
	"sink/go/unescaped-template": {`import "text/template"`, `import "html/template"`},
	"sink/go/file-path":          {`os.Open(dir + name)`, `os.Open("static.txt")`},
	"sink/go/tls-off":            {`&tls.Config{InsecureSkipVerify: true}`, `&tls.Config{MinVersion: tls.VersionTLS12}`},
	"sink/go/weak-crypto":        {`import "crypto/md5"`, `import "crypto/sha256"`},
	"sink/go/unsafe":             {`import "unsafe"`, `import "sync"`},

	"sink/tsjs/sql-template":     {"db.query(`SELECT * FROM u WHERE id = ${id}`)", "db.query(`SELECT * FROM u WHERE id = $1`, [id])"},
	"sink/tsjs/sql-concat":       {`const q = "SELECT * FROM u WHERE id = " + id;`, `const q = "hello " + id;`},
	"sink/tsjs/command-exec":     {`const { exec } = require('child_process');`, `const fs = require('fs');`},
	"sink/tsjs/eval":             {`eval(code)`, `evaluate(code)`},
	"sink/tsjs/deserialization":  {`const s = require('node-serialize');`, `JSON.parse(s)`},
	"sink/tsjs/file-path":        {`res.sendFile(name)`, `res.json(name)`},
	"sink/tsjs/reflected-output": {`res.send("hi " + req.query.name)`, `res.send("hi")`},
	"sink/tsjs/tls-off":          {`{ rejectUnauthorized: false }`, `{ rejectUnauthorized: true }`},
	"sink/tsjs/weak-crypto":      {`crypto.createHash('md5')`, `crypto.createHash('sha256')`},
	"sink/tsjs/jwt-unverified":   {`const p = jwt.decode(token)`, `const p = jwt.verify(token, key)`},
	"sink/tsjs/cors-any":         {`cors({ origin: '*' })`, `cors({ origin: 'https://a.example' })`},

	"sink/angular/bypass-sanitizer":   {`this.s.bypassSecurityTrustHtml(html)`, `this.s.sanitize(ctx, html)`},
	"sink/angular/inner-html-binding": {`<div [innerHTML]="bio"></div>`, `<div>{{ bio }}</div>`},
	"sink/angular/native-element":     {`this.el.nativeElement.focus()`, `this.el.focus()`},
	"sink/angular/eval":               {`new Function(src)()`, `new Map()`},
	"sink/angular/inner-html":         {`el.innerHTML = html;`, `el.textContent = html;`},
	"sink/angular/token-in-storage":   {`localStorage.setItem('token', t)`, `localStorage.setItem('theme', t)`},
	"sink/angular/client-secret":      {`headers.set('X-Api-Key', 'q8Zt41LmPx02')`, `headers.set('X-Api-Key', this.key)`}, // ship:allow-secret: fake credential shape
	"sink/react/client-secret":        {"const password = `hunter2222`;", "const url = `/login?token=${t}`;"},             // ship:allow-secret: fake credential shape
	"sink/react/dynamic-url":          {`<a href={u.website}>x</a>`, `<a href="/home"><img src={logo} /></a>`},
	"sink/angular/srcdoc":             {`<iframe [srcdoc]="page">`, `<iframe [src]="page">`},
	"sink/angular/settings-file":      {"src/environments/environment.prod.ts", "src/app/environment.service.html"},
	"sink/react/srcdoc":               {`<iframe srcDoc={page} />`, `<iframe src={page} />`},
	"sink/react/settings-file":        {"public/config.json", "src/app/reconfig.ts"},
	"sink/react/dangerous-html":       {`dangerouslySetInnerHTML={{ __html: x }}`, `<p>{x}</p>`},
	"sink/react/javascript-url":       {`<a href="javascript:void(0)">`, `<a href="/home">`},
	"sink/react/eval":                 {`eval(x)`, `retrieval(x)`},
	"sink/react/inner-html":           {`ref.current.innerHTML = x`, `ref.current.innerText = x`},
	"sink/react/token-in-storage":     {`sessionStorage.setItem("jwt", t)`, `sessionStorage.setItem("tab", t)`},

	"sink/python/sql-fstring":            {`cur.execute(f"SELECT * FROM u WHERE id = {uid}")`, `cur.execute("SELECT * FROM u WHERE id = %s", (uid,))`},
	"sink/python/django-raw-sql":         {`User.objects.raw("SELECT 1")`, `User.objects.filter(id=1)`},
	"sink/python/command-exec":           {`os.system(cmd)`, `os.path.join(a, b)`},
	"sink/python/deserialization":        {`pickle.loads(data)`, `json.loads(data)`},
	"sink/python/eval":                   {`eval(expr)`, `literal_eval(expr)`},
	"sink/python/unescaped-template":     {`{{ comment|safe }}`, `{{ comment }}`},
	"sink/python/file-path":              {`return send_file(path)`, `return render(path)`},
	"sink/python/ssrf":                   {`requests.get(request.args["url"])`, `requests.get(SETTINGS_URL)`},
	"sink/python/tls-off":                {`requests.get(u, verify=False)`, `requests.get(u, verify=True)`},
	"sink/python/weak-crypto":            {`hashlib.md5(pw)`, `hashlib.sha256(pw)`},
	"sink/python/django-unsafe-settings": {"DEBUG = True", "DEBUG = False"},

	"sink/other/ci-injection":     {"run: echo ${{ github.event.issue.title }}", "run: echo ${{ github.sha }}"},
	"sink/other/actuator-exposed": {"management.endpoints.web.exposure.include=*", "management.endpoints.web.exposure.include=health"},
	"sink/other/pipe-to-shell":    {"RUN curl -fsSL https://x.example/i.sh | sh", "RUN curl -fsSL -o i.sh https://x.example/i.sh"},
	"sink/other/world-writable":   {"chmod -R 777 /app", "chmod 755 /app"},
	"sink/other/proxy-config":     {"autoindex on;", "autoindex off;"},

	"auth/java/security-config":      {"@Bean SecurityFilterChain chain(HttpSecurity http) {", "@Bean FilterChain chain() {"},
	"auth/java/auth-extension":       {"class Tokens extends OncePerRequestFilter {", "private final PermissionEvaluator rights;"},
	"auth/java/token":                {"Jwts.parserBuilder()", "Joints.parser()"},
	"auth/java/oidc":                 {"OidcUser user", "User user"},
	"auth/java/rights":               {"SecurityContextHolder.getContext()", `@PreAuthorize("isAuthenticated()")`},
	"auth/java/password":             {"new BCryptPasswordEncoder()", "new Encoder()"},
	"auth/go/auth-library":           {`"github.com/golang-jwt/jwt/v5"`, `"golang.org/x/crypto/ssh"`},
	"auth/go/credential-read":        {`r.Header.Get("Authorization")`, `r.Header.Get("Accept")`},
	"auth/go/access-check":           {"func (s *Server) requireLogin(next Handler) Handler {", "func parseTokens(s string) []string {"},
	"auth/tsjs/server-auth-library":  {`import jwt from 'jsonwebtoken';`, `import fs from 'fs';`},
	"auth/react/server-auth-library": {`import { jwtVerify } from 'jose';`, `import { cookies } from 'next/headers';`},
	"auth/react/access-check":        {"export async function verifySessionToken(t: string) {", "export function Session() {"},
	"auth/angular/access-check":      {"const isAdmin = () => role() === 'admin';", "const routes = [];"},
	"auth/tsjs/guard":                {"class Roles implements CanActivate {", "class Roles implements OnInit {"},
	"auth/tsjs/access-check":         {"const isAdmin = (u) => u.role === 'admin';", "const tokenize = (s) => s.split(' ');"},
	"auth/angular/guard":             {"export const signedIn: CanActivateFn = () =>", "export const signedIn = () =>"},
	"auth/angular/auth-library":      {`from 'keycloak-angular'`, `from '@angular/core'`},
	"auth/react/auth-library":        {`from "next-auth/jwt"`, `from "next-auth/react"`},
	"auth/python/auth-library":       {"from jose import jwt", "import json"},
	"auth/python/fastapi-security":   {`OAuth2PasswordBearer(tokenUrl="token")`, `Depends(get_db)`},
	"auth/python/django-extension":   {"class IsOwner(permissions.BasePermission):", "class Owner(models.Model):"},
	"auth/python/access-check":       {"def has_permission(self, request, view):", "def parse_tokens(text):"},
	"auth/other/oidc-config":         {"issuer-uri: https://id.example", "service-uri: https://a.example"},

	"sink/common/private-key":     {"-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----"},
	"sink/common/cloud-token":     {"key = AKIAABCDEFGHIJKLMNOP", "key = AKIA"},                                                              // ship:allow-secret: fake key shape
	"sink/common/jwt":             {"const t = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl'", "const t = 'eyJhbGciOiJIUzI1NiJ9'"}, // ship:allow-secret: fake token shape
	"sink/common/basic-auth":      {"headers.set('X', 'Basic c3ZjOmh1bnRlcjIyMg==')", "headers.set('X', 'Basic ' + value)"},                  // ship:allow-secret: fake credential shape
	"sink/common/url-credentials": {"amqp://svc:hunter22@mq.internal", "https://host:8080/a@b"},                                              // ship:allow-secret: fake credential shape
	"sink/common/secret-literal":  {`private static final String DB_PASSWORD = "hunter22";`, `String password = request.getParameter("p");`},
	"sink/other/secret-config":    {"spring.datasource.password=hunter22", "spring.datasource.password=${DB_PASSWORD}"},
}

func TestPatternSamples(t *testing.T) {
	tables := map[string][]Pattern{"sink/common": CommonSinks}
	for eco, ps := range EntryPatterns {
		tables["entry/"+string(eco)] = ps
	}
	for eco, ps := range SinkPatterns {
		tables["sink/"+string(eco)] = ps
	}
	for eco, ps := range AuthPatterns {
		tables["auth/"+string(eco)] = ps
	}
	used := map[string]bool{}
	for table, ps := range tables {
		for _, p := range ps {
			key := table + "/" + p.Name
			used[key] = true
			s, ok := patternSamples[key]
			if !ok {
				t.Errorf("%s: no sample", key)
				continue
			}
			// a path pattern's samples are paths, a content pattern's text
			if !p.Re.MatchString(s.pos) {
				t.Errorf("%s: does not match %q", key, s.pos)
			}
			if p.Re.MatchString(s.neg) {
				t.Errorf("%s: matches %q", key, s.neg)
			}
		}
	}
	for key := range patternSamples {
		if !used[key] {
			t.Errorf("%s: sample for no pattern", key)
		}
	}
}

func TestSignals(t *testing.T) {
	cases := []struct {
		name        string
		eco         Ecosystem
		path, body  string
		entry, sink bool
	}{
		{"path entry", Python, "proj/urls.py", "x = 1", true, false},
		{"content entry", Go, "main.go", `http.HandleFunc("/", h)`, true, false},
		{"ecosystem sink", Go, "db.go", `"os/exec"`, false, true},
		{"secret in config", Other, "app.yaml", "password: hunter22", false, true},
		{"secret literal in code", TSJS, "a.ts", `const apiKey = "sk-live-abcdef";`, false, true},
		{"assignment in code is no secret", TSJS, "a.ts", "this.password = password;\npassword: string;", false, false},
		{"field declaration is no secret even in config", Other, "a.yaml", "password: string;\nthis.password = password;", false, false},
		{"other table has no entries", Other, "urls.py", "", false, false},
		{"java pattern not applied to go", Go, "a.go", "@RestController", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entry, sink := signals(tc.eco, tc.path, []byte(tc.body))
			if entry != tc.entry || sink != tc.sink {
				t.Errorf("signals = %v, %v; want %v, %v", entry, sink, tc.entry, tc.sink)
			}
		})
	}
}
