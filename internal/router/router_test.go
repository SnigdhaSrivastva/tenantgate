package router

import (
	"testing"
	"time"

	"github.com/SnigdhaSrivastva/tenantgate/internal/config"
)

func TestPriorityAndBreaker(t *testing.T) {
	r := New([]config.Upstream{
		{Name: "backup", BaseURL: "http://b", Models: []string{"m"}, Priority: 2},
		{Name: "primary", BaseURL: "http://a", Models: []string{"m", "n"}, Priority: 1},
	})
	now := time.Unix(0, 0)
	for _, u := range r.All() {
		u.breaker.now = func() time.Time { return now }
	}
	c := r.Candidates("m")
	if len(c) != 2 || c[0].Name != "primary" {
		t.Fatalf("want primary first, got %v", names(c))
	}
	p := c[0]
	for i := 0; i < Threshold; i++ {
		p.Failure()
	}
	if p.State() != "open" {
		t.Fatalf("state = %s, want open", p.State())
	}
	if c := r.Candidates("m"); len(c) != 1 || c[0].Name != "backup" {
		t.Fatalf("open breaker should be skipped, got %v", names(c))
	}
	now = now.Add(Cooldown + time.Second)
	if !p.Available() {
		t.Fatal("half-open should allow one probe")
	}
	if p.Available() {
		t.Fatal("half-open should allow only one probe at a time")
	}
	p.Success()
	if p.State() != "closed" {
		t.Fatalf("successful probe should close breaker, got %s", p.State())
	}
	if got := r.Models(); len(got) != 2 {
		t.Fatalf("models = %v", got)
	}
}

func names(us []*Upstream) []string {
	var s []string
	for _, u := range us {
		s = append(s, u.Name)
	}
	return s
}
