// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"testing"
	"time"
)

func TestOwnership(t *testing.T) {
	now:=time.Date(2026,12,9,12,0,0,0,time.UTC)
	for _,c:=range []struct{raw,state string; fail bool}{
		{`{"policy_present":"no","job_present":"no","job_state":"none","job_end_utc":"none"}`,"no_active_job_or_policy_observed",false},
		{`{"policy_present":"yes","job_present":"no","job_state":"none","job_end_utc":"none"}`,"held_configured_native_backup_policy",false},
		{`{"policy_present":"no","job_present":"yes","job_state":"Running","job_end_utc":"none"}`,"held_active_or_unknown_native_job",false},
		{`{"policy_present":"no","job_present":"yes","job_state":"Unknown","job_end_utc":"none"}`,"held_active_or_unknown_native_job",false},
		{`{"policy_present":"no","job_present":"yes","job_state":"Completed","job_end_utc":"2026-12-09T11:00:00Z"}`,"no_active_job_or_policy_observed",false},
		{`{"policy_present":"no","job_present":"yes","job_state":"Completed","job_end_utc":"none"}`,"",true},
		{`{"policy_present":"no","job_present":"no","job_state":"Running","job_end_utc":"none"}`,"",true},
	} {
		o,err:=decodeOwnership([]byte(c.raw),now)
		if (err!=nil)!=c.fail || (!c.fail && o.State!=c.state) {t.Fatalf("%+v %v",o,err)}
	}
}
