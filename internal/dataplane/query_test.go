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
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	scopedb "github.com/scopedb/goscopedb"
	"github.com/scopedb/scopedb-cli/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExecuteCancelsSubmittedStatementOnInterrupt(t *testing.T) {
	const statementID = "01989a4e-4ee2-7e63-87a5-65ac3b5161dc.ownership-tag"
	getStarted := make(chan struct{})
	var closeOnce sync.Once
	var cancelCalled atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.Method + " " + request.URL.Path {
		case http.MethodPost + " /v1/statements":
			_, _ = writer.Write([]byte(`{"statement_id":"` + statementID + `","status":"running","created_at":"2026-09-09T00:00:00Z","progress":{}}`))
		case http.MethodGet + " /v1/statements/" + statementID:
			closeOnce.Do(func() { close(getStarted) })
			<-request.Context().Done()
		case http.MethodPost + " /v1/statements/" + statementID + "/cancel":
			cancelCalled.Store(true)
			_, _ = writer.Write([]byte(`{"statement_id":"` + statementID + `","status":"cancelled","created_at":"2026-09-09T00:00:00Z","progress":{}}`))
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
	require.Equal(t, scopedb.StatementStatusCancelled, interrupted.CancelResult.Status)
	require.NoError(t, interrupted.CancelErr)
	require.True(t, cancelCalled.Load(), "server-side cancel endpoint was not called")
}

func TestExecuteRefreshFailureAfterFailedCancelIsReported(t *testing.T) {
	const statementID = "01989a4e-4ee2-7e63-87a5-65ac3b5161dc.ownership-tag"
	getStarted := make(chan struct{})
	var closeOnce sync.Once
	var cancelCalled atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.Method + " " + request.URL.Path {
		case http.MethodPost + " /v1/statements":
			_, _ = writer.Write([]byte(`{"statement_id":"` + statementID + `","status":"running","created_at":"2026-09-09T00:00:00Z","progress":{}}`))
		case http.MethodGet + " /v1/statements/" + statementID:
			if cancelCalled.Load() {
				writer.WriteHeader(http.StatusServiceUnavailable)
				_, _ = writer.Write([]byte(`{"error":{"code":"service_unavailable","message":"down"}}`))
				return
			}
			closeOnce.Do(func() { close(getStarted) })
			<-request.Context().Done()
		case http.MethodPost + " /v1/statements/" + statementID + "/cancel":
			cancelCalled.Store(true)
			_, _ = writer.Write([]byte(`{"statement_id":"` + statementID + `","status":"failed"}`))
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
	require.Equal(t, scopedb.StatementStatusFailed, interrupted.CancelResult.Status)
	require.Empty(t, interrupted.FailureMessage)
	require.Error(t, interrupted.RefreshErr)
	require.Contains(t, interrupted.Error(), "statement failed (could not fetch failure details:")
}
