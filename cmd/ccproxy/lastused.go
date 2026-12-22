package main

import (
	"context"
	"errors"
	"time"

	"github.com/IUCLabs/ccproxy/internal/lastused"
	"github.com/IUCLabs/ccproxy/internal/store"
)

var errNoTouch = errors.New("store cannot record key use")

var _ lastused.Toucher = (*store.Store)(nil)

// TouchKeys redacts and classifies touch errors, as Ping does.
func (s redactingStore) TouchKeys(ctx context.Context, used map[string]time.Time) error {
	t, ok := s.dbStore.(lastused.Toucher)
	if !ok {
		return errNoTouch
	}
	return s.redact(t.TouchKeys(ctx, used))
}

// toucher returns o, or nil until Run has opened the store.
func (o *dbOpener) toucher() lastused.Toucher {
	if _, err := o.current(); err != nil {
		return nil
	}
	return o
}

// TouchKeys records key use on whichever store is open, through withStore so
// an auth failure signals a reopen and a store swapped mid-write is retried.
func (o *dbOpener) TouchKeys(ctx context.Context, used map[string]time.Time) error {
	_, err := withStore(o, func(s dbStore) (struct{}, error) {
		t, ok := s.(lastused.Toucher)
		if !ok {
			return struct{}{}, errNoTouch
		}
		return struct{}{}, t.TouchKeys(ctx, used)
	})
	return err
}
