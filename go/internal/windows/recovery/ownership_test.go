// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"testing"
	"time"
)

func TestOwnership(t *testing.T) {
	now:=time.Date(2026,12,9,12,0,0,0,time.UTC)
	for _,c:=range []struct{policy,present,state,kind,start,end,want string; fail,placeholder bool}{
		{"no","no","none","none","none","none","no_active_job_or_policy_observed",false,false},
		{"yes","no","none","none","none","none","held_configured_native_backup_policy",false,false},
		{"no","yes","Unknown","None","none","none","no_active_job_or_policy_observed",false,true},
		{"yes","yes","Unknown","None","none","none","held_configured_native_backup_policy",false,true},
		{"no","yes","Unknown","Backup","none","none","held_active_or_unknown_native_job",false,false},
		{"no","yes","Unknown","None","2026-12-09T11:00:00Z","none","held_active_or_unknown_native_job",false,false},
		{"no","yes","Unknown","None","none","2026-12-09T11:00:00Z","held_active_or_unknown_native_job",false,false},
		{"no","yes","Running","None","none","none","held_active_or_unknown_native_job",false,false},
		{"no","yes","Completed","Backup","2026-12-09T10:00:00Z","2026-12-09T11:00:00Z","no_active_job_or_policy_observed",false,false},
		{"no","yes","Completed","Backup","none","none","",true,false},
		{"no","yes","Completed","Backup","2026-12-09T11:00:00Z","2026-12-09T10:00:00Z","",true,false},
		{"no","no","Running","Backup","none","none","",true,false},
	} {
		raw,err:=json.Marshal(map[string]string{"policy_present":c.policy,"job_present":c.present,"job_state":c.state,"job_type":c.kind,"job_start_utc":c.start,"job_end_utc":c.end})
		if err!=nil {t.Fatal(err)}
		o,err:=decodeOwnership(raw,now)
		if (err!=nil)!=c.fail || (!c.fail && (o.State!=c.want || o.EmptyJobPlaceholder!=c.placeholder)) {t.Fatalf("%+v %v",o,err)}
	}
	if _,err:=decodeOwnership([]byte(`{"policy_present":"no","job_present":"yes","job_state":"Unknown","job_end_utc":"none"}`),now);err==nil {t.Fatal("accepted incomplete job projection")}
}
