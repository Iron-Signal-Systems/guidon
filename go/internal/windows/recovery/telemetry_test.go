// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

type failedTelemetryWriter struct{}
func (failedTelemetryWriter) Write([]byte)(int,error){return 0,errors.New("sink unavailable")}
func TestCaptureTelemetry(t *testing.T) {
	var out bytes.Buffer
	x:=newCaptureTelemetry(&out,"019b0000-0000-7000-8000-000000000001")
	if n,err:=x.Write([]byte("private raw path"));err!=nil || n!=16 {t.Fatal(n,err)}
	if err:=x.emit("native_process_started",42);err!=nil {t.Fatal(err)}
	var p captureProgress
	if err:=json.Unmarshal(out.Bytes(),&p);err!=nil || p.NativeOutputBytes!=16 || p.ProcessID!=42 {t.Fatalf("%+v %v",p,err)}
	if bytes.Contains(out.Bytes(),[]byte("private raw path")) {t.Fatal("raw output leaked")}
	y:=newCaptureTelemetry(failedTelemetryWriter{},"id")
	if err:=y.emit("native_process_started",1);err==nil {t.Fatal("missing sink error")}
	if n,err:=y.Write([]byte("data"));n!=4 || err!=nil {t.Fatal("native pipe interrupted")}
}
