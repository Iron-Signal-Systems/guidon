// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"
)

// captureTelemetry reports bounded structured progress without retaining
// raw native output (which may contain paths). It is not percent complete.
type captureTelemetry struct {
	mu sync.Mutex
	emitMu sync.Mutex
	out io.Writer
	operation string
	now func() time.Time
	started time.Time
	last time.Time
	bytes uint64
	pid int
	err error
}

type captureProgress struct {
	OperationID string `json:"operation_id"`
	Stage string `json:"stage"`
	ObservedUTC time.Time `json:"observed_utc"`
	ElapsedSeconds int64 `json:"elapsed_seconds"`
	ProcessID int `json:"process_id"`
	NativeOutputBytes uint64 `json:"native_output_bytes"`
}

func newCaptureTelemetry(out io.Writer,id string) *captureTelemetry {
	now:=func() time.Time{return time.Now().UTC()}
	return &captureTelemetry{out:out,operation:id,now:now,started:now()}
}

// Write drains native output even when telemetry delivery fails. A logging
// failure must not break the native backup process's stdout/stderr pipes.
func (t *captureTelemetry) Write(b []byte) (int,error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if uint64(len(b))>^uint64(0)-t.bytes {t.bytes=^uint64(0)} else {t.bytes+=uint64(len(b))}
	return len(b),nil
}

func (t *captureTelemetry) emit(stage string,pid int) error {
	t.emitMu.Lock()
	defer t.emitMu.Unlock()
	t.mu.Lock()
	bytes:=t.bytes
	t.mu.Unlock()
	if pid>0 {t.pid=pid}
	if t.err!=nil {return t.err}
	at:=t.now()
	p:=captureProgress{t.operation,stage,at,int64(at.Sub(t.started)/time.Second),t.pid,bytes}
	b,err:=json.Marshal(p)
	if err==nil {
		b=append(b,'\n')
		n,e:=t.out.Write(b)
		err=e
		if err==nil && n!=len(b) {err=io.ErrShortWrite}
	}
	if err!=nil {t.err=fmt.Errorf("capture telemetry: %w",err)}
	t.last=at
	return t.err
}
