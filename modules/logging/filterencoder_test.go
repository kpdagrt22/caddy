// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package logging

import (
	"encoding/json"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

func TestFilterEncoderUnmarshalCaddyfileFieldFilters(t *testing.T) {
	const field = "request>headers>Authorization"
	for i, tc := range []struct {
		input      string
		wantErr    bool
		wantFilter string
	}{
		{
			input: `filter {
				request>headers>Authorization regexp "Bearer\s+\S+" "Bearer REDACTED"
				request>headers>Authorization delete
			}`,
			wantErr: true,
		},
		{
			input: `filter {
				request>headers>Authorization delete
				request>headers>Authorization regexp "Bearer\s+\S+" "Bearer REDACTED"
			}`,
			wantErr: true,
		},
		{
			input: `filter {
				fields {
					request>headers>Authorization hash
				}
				request>headers>Authorization regexp "Bearer\s+\S+" "Bearer REDACTED"
			}`,
			wantErr: true,
		},
		{
			input: `filter {
				request>headers>Authorization delete
				request>headers>Authorization delete
			}`,
			wantErr: true,
		},
		{
			input: `filter {
				request>headers>Authorization regexp "Bearer\s+\S+" "Bearer REDACTED"
			}`,
			wantFilter: "regexp",
		},
		{
			input: `filter {
				request>headers>Authorization regexp "Bearer\s+\S+" "Bearer REDACTED"
				request>headers>Authorization regexp "Basic\s+\S+" "Basic REDACTED"
			}`,
			wantFilter: "multi_regexp",
		},
		{
			input: `filter {
				request>headers>Cookie delete
				request>headers>Authorization regexp "Bearer\s+\S+" "Bearer REDACTED"
			}`,
			wantFilter: "regexp",
		},
	} {
		fe := new(FilterEncoder)
		err := fe.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tc.input))
		if tc.wantErr {
			if err == nil {
				t.Errorf("Test %d: expected error but got none; fields: %s", i, fe.FieldsRaw)
			}
			continue
		}
		if err != nil {
			t.Errorf("Test %d: unexpected error: %v", i, err)
			continue
		}
		var got struct {
			Filter string `json:"filter"`
		}
		if err := json.Unmarshal(fe.FieldsRaw[field], &got); err != nil {
			t.Errorf("Test %d: decoding filter for %s: %v", i, field, err)
			continue
		}
		if got.Filter != tc.wantFilter {
			t.Errorf("Test %d: expected filter %q for %s, got %q", i, tc.wantFilter, field, got.Filter)
		}
	}
}
