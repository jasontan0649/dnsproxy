package app

import (
	"context"
	"errors"
	"fmt"
)

// Group runs multiple long-lived application services under one lifecycle.
// If any service exits unexpectedly, the remaining services are cancelled.
type Group struct {
	services []Service
}

func NewGroup(services ...Service) (*Group, error) {
	if len(services) == 0 {
		return nil, fmt.Errorf("service group cannot be empty")
	}
	for index, service := range services {
		if service == nil {
			return nil, fmt.Errorf("service at index %d cannot be nil", index)
		}
	}
	return &Group{services: append([]Service(nil), services...)}, nil
}

func (g *Group) Run(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("context cannot be nil")
	}
	if ctx.Err() != nil {
		return nil
	}

	groupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		index int
		err   error
	}
	results := make(chan result, len(g.services))
	for index, service := range g.services {
		index, service := index, service
		go func() {
			results <- result{index: index, err: service.Run(groupCtx)}
		}()
	}

	completed := 0
	var serviceErrors []error
	for completed < len(g.services) {
		select {
		case <-ctx.Done():
			cancel()
			for completed < len(g.services) {
				result := <-results
				completed++
				if result.err != nil && !errors.Is(result.err, context.Canceled) {
					serviceErrors = append(serviceErrors, fmt.Errorf("service %d shutdown: %w", result.index, result.err))
				}
			}
			return errors.Join(serviceErrors...)
		case result := <-results:
			completed++
			if ctx.Err() != nil {
				if result.err != nil && !errors.Is(result.err, context.Canceled) {
					serviceErrors = append(serviceErrors, fmt.Errorf("service %d shutdown: %w", result.index, result.err))
				}
				continue
			}
			if result.err == nil {
				serviceErrors = append(serviceErrors, fmt.Errorf("service %d stopped unexpectedly", result.index))
			} else {
				serviceErrors = append(serviceErrors, fmt.Errorf("service %d failed: %w", result.index, result.err))
			}
			cancel()
			for completed < len(g.services) {
				other := <-results
				completed++
				if other.err != nil && !errors.Is(other.err, context.Canceled) {
					serviceErrors = append(serviceErrors, fmt.Errorf("service %d shutdown: %w", other.index, other.err))
				}
			}
			return errors.Join(serviceErrors...)
		}
	}
	return errors.Join(serviceErrors...)
}
