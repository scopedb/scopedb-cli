// Copyright 2026 ScopeDB, Inc.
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

package dataplane

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/klauspost/compress/zstd"
	scopedb "github.com/scopedb/goscopedb"
	"github.com/scopedb/scopedb-cli/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExecuteCancelsSubmittedStatementOnInterrupt(t *testing.T) {
	const statementID = "01989a4e-4ee2-7e63-87a5-65ac3b5161dc"
	for _, tc := range []struct {
		status  scopedb.StatementStatus
		message string
	}{
		{scopedb.StatementStatusCancelled, "server cancellation confirmed"},
		{scopedb.StatementStatusFinished, "statement already completed"},
		{scopedb.StatementStatusFailed, "statement already failed"},
	} {
		t.Run(string(tc.status), func(t *testing.T) {
			getStarted := make(chan struct{})
			var closeOnce sync.Once
			var cancelCalled atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.Header().Set("Content-Type", "application/json")
				switch request.Method + " " + request.URL.Path {
				case http.MethodPost + " /v1/statements":
					assert.Empty(t, request.URL.Query().Get("format"))
					var submission struct {
						Format string `json:"format"`
					}
					var body io.Reader = request.Body
					if request.Header.Get("Content-Encoding") == "zstd" {
						reader, err := zstd.NewReader(request.Body)
						if !assert.NoError(t, err) {
							return
						}
						defer reader.Close()
						body = reader
					}
					if assert.NoError(t, json.NewDecoder(body).Decode(&submission)) {
						assert.Equal(t, "json", submission.Format)
					}
					_, _ = writer.Write([]byte(`{"statement_id":"` + statementID + `","status":"running","created_at":"2026-09-09T00:00:00Z","progress":{}}`))
				case http.MethodGet + " /v1/statements/" + statementID:
					closeOnce.Do(func() { close(getStarted) })
					<-request.Context().Done()
				case http.MethodPost + " /v1/statements/" + statementID + "/cancel":
					cancelCalled.Store(true)
					assert.Empty(t, request.URL.Query().Get("format"))
					_, _ = writer.Write([]byte(`{"statement_id":"` + statementID + `","status":"` + string(tc.status) + `"}`))
				default:
					assert.Failf(t, "unexpected request", "%s %s", request.Method, request.URL.Path)
					writer.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)

			ctx, cancel := context.WithCancel(t.Context())
			go func() {
				<-getStarted
				cancel()
			}()
			service := QueryService{HTTPClient: server.Client()}
			_, err := service.Execute(ctx, auth.Access{Endpoint: server.URL, APIKey: "secret"}, "SELECT 1 AS ready")
			var interrupted *InterruptedError
			require.ErrorAs(t, err, &interrupted)
			require.Equal(t, statementID, interrupted.StatementID)
			require.ErrorIs(t, interrupted, context.Canceled)
			require.NoError(t, interrupted.CancelErr)
			require.NotNil(t, interrupted.CancelResult)
			require.Equal(t, tc.status, interrupted.CancelResult.Status)
			require.Contains(t, interrupted.Error(), tc.message)
			require.True(t, cancelCalled.Load(), "server-side cancel endpoint was not called")
		})
	}
}
