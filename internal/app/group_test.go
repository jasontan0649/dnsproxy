package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type groupTestService struct {
	run func(context.Context) error
}

func (s groupTestService) Run(ctx context.Context) error { return s.run(ctx) }

func TestGroupStopsAllServicesWhenContextCancelled(t *testing.T) {
	first := groupTestService{run: func(ctx context.Context) error { <-ctx.Done(); return nil }}
	second := groupTestService{run: func(ctx context.Context) error { <-ctx.Done(); return nil }}
	group, err := NewGroup(first, second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- group.Run(ctx) }()
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("group did not stop after cancellation")
	}
}

func TestGroupCancelsOtherServicesWhenOneFails(t *testing.T) {
	failure := errors.New("listener failed")
	first := groupTestService{run: func(context.Context) error { return failure }}
	second := groupTestService{run: func(ctx context.Context) error { <-ctx.Done(); return nil }}
	group, err := NewGroup(first, second)
	if err != nil {
		t.Fatal(err)
	}
	err = group.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "listener failed") {
		t.Fatalf("Run() error = %v, want listener failure", err)
	}
}

func TestNewGroupRejectsNilAndEmptyServices(t *testing.T) {
	if _, err := NewGroup(); err == nil {
		t.Fatal("NewGroup() accepted empty services")
	}
	if _, err := NewGroup(nil); err == nil {
		t.Fatal("NewGroup() accepted nil service")
	}
}
