package limits

import (
	"testing"
	"time"
)

func TestRateLimiterBurstAndRefill(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewRateLimiter()
	l.now = func() time.Time { return now }
	for i := 0; i < 60; i++ {
		if ok, _ := l.Allow("a", 60); !ok {
			t.Fatalf("request %d denied within burst", i)
		}
	}
	ok, wait := l.Allow("a", 60)
	if ok || wait <= 0 || wait > time.Second {
		t.Fatalf("61st request: ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.Allow("b", 60); !ok {
		t.Fatal("tenant b must not share tenant a's bucket")
	}
	now = now.Add(time.Second)
	if ok, _ := l.Allow("a", 60); !ok {
		t.Fatal("bucket should refill one token per second at 60 rpm")
	}
	if ok, _ := l.Allow("a", 0); !ok {
		t.Fatal("rpm 0 means unlimited")
	}
}

func TestBudgetMonthRollover(t *testing.T) {
	now := time.Date(2026, 1, 31, 23, 0, 0, 0, time.UTC)
	b := NewBudget()
	b.now = func() time.Time { return now }
	b.Add("a", 9.5)
	if b.Exceeded("a", 10) {
		t.Fatal("9.5 of 10 is not exceeded")
	}
	b.Add("a", 0.5)
	if !b.Exceeded("a", 10) {
		t.Fatal("10 of 10 is exceeded")
	}
	if b.Exceeded("a", 0) {
		t.Fatal("0 budget means unlimited")
	}
	b.AddAt("a", 100, now.AddDate(0, -1, 0)) // last month: ignored
	now = now.Add(2 * time.Hour)             // February
	if b.Spent("a") != 0 {
		t.Fatalf("spend should reset in a new month, got %v", b.Spent("a"))
	}
}
