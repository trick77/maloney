package fakes

import (
	"math/rand/v2"
)

// Seed is one repository New creates: its files on main, one commit.
type Seed struct {
	Project, Slug string
	Files         map[string][]byte
	// Public is the visibility the GitHub API names. It opens nothing: every
	// request needs a known token.
	Public bool
}

// The seeded project and its repositories.
const (
	SeedProject = "SHOP"
	// SeedVulnerable holds one SQL injection: the line Flaw.
	SeedVulnerable = "shop-api"
	// SeedClean holds nothing to find.
	SeedClean = "shop-web"
	// SeedInfra matches the default exclude_repos glob *-infra.
	SeedInfra = "shop-infra"
	// SeedLarge is LargeBytes of incompressible data: over a clone cap
	// between it and the small repos.
	SeedLarge = "shop-media"
	// LargeBytes is SeedLarge's blob size.
	LargeBytes = 2 << 20
	// SmallMax bounds the small seeds' packs; a clone cap at or above it
	// and below LargeBytes keeps them and refuses SeedLarge.
	SmallMax = 64 << 10
)

// Flaw is SeedVulnerable's SQL injection line, as its file holds it.
const Flaw = `	rows, err := db.Query("SELECT id, name FROM customers WHERE name = '" + name + "'")`

// FlawFile is the file Flaw is in, FlawLine its line number.
const (
	FlawFile = "handlers.go"
	FlawLine = 19
)

const apiMain = `package main

import (
	"database/sql"
	"log"
	"net/http"
)

func main() {
	db, err := sql.Open("sqlite", "shop.db")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/customers", customers(db))
	http.HandleFunc("/orders", orders(db))
	log.Fatal(http.ListenAndServe(":8080", nil))
}
`

const apiHandlers = `package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
)

type customer struct {
	ID   int    ` + "`json:\"id\"`" + `
	Name string ` + "`json:\"name\"`" + `
}

// customers lists the customers with the given name.
func customers(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
` + Flaw + `
		if err != nil {
			http.Error(w, "query failed", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		var out []customer
		for rows.Next() {
			var c customer
			if err := rows.Scan(&c.ID, &c.Name); err != nil {
				http.Error(w, "scan failed", http.StatusInternalServerError)
				return
			}
			out = append(out, c)
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}

// orders lists one customer's orders.
func orders(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.URL.Query().Get("customer"))
		if err != nil {
			http.Error(w, "customer must be a number", http.StatusBadRequest)
			return
		}
		rows, err := db.Query("SELECT id, total FROM orders WHERE customer_id = ?", id)
		if err != nil {
			http.Error(w, "query failed", http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		w.WriteHeader(http.StatusOK)
	}
}
`

const webMain = `package main

import (
	"html/template"
	"log"
	"net/http"
)

var page = template.Must(template.New("page").Parse("<h1>{{.}}</h1>"))

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_ = page.Execute(w, r.URL.Query().Get("title"))
	})
	log.Fatal(http.ListenAndServe(":8081", nil))
}
`

// DefaultSeeds are the demo repositories: SHOP with a vulnerable service,
// a clean one, an infra repo and one too large to clone.
func DefaultSeeds() []Seed {
	return []Seed{
		{Project: SeedProject, Slug: SeedVulnerable, Files: map[string][]byte{
			"go.mod":    []byte("module example.invalid/shop-api\n\ngo 1.24\n"),
			"main.go":   []byte(apiMain),
			FlawFile:    []byte(apiHandlers),
			"README.md": []byte("# shop-api\n\nCustomer and order lookups.\n"),
		}},
		{Project: SeedProject, Slug: SeedClean, Files: map[string][]byte{
			"go.mod":  []byte("module example.invalid/shop-web\n\ngo 1.24\n"),
			"main.go": []byte(webMain),
		}},
		{Project: SeedProject, Slug: SeedInfra, Files: map[string][]byte{
			"main.tf": []byte("resource \"null_resource\" \"shop\" {}\n"),
		}},
		{Project: SeedProject, Slug: SeedLarge, Files: map[string][]byte{
			"README.md":  []byte("# shop-media\n\nProduct images.\n"),
			"assets.bin": noise(LargeBytes),
		}},
	}
}

// noise is n bytes no compressor shrinks, the same every run.
func noise(n int) []byte {
	r := rand.NewChaCha8([32]byte{'f', 'a', 'k', 'e', 's'})
	b := make([]byte, n)
	_, _ = r.Read(b)
	return b
}
