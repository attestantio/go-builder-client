// Copyright © 2026 Attestant Limited.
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

package http_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	client "github.com/attestantio/go-builder-client"
	"github.com/attestantio/go-builder-client/api"
	"github.com/attestantio/go-builder-client/api/gloas"
	buildhttp "github.com/attestantio/go-builder-client/http"
	consensusgloas "github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

var (
	testParentHash = phase0.Hash32{0x01}
	testParentRoot = phase0.Root{0x02}
	testPubkey     = phase0.BLSPubKey{0xaa}
	testSlot       = phase0.Slot(1234)
)

func testAuth() *gloas.SignedBuilderRequestAuth {
	return &gloas.SignedBuilderRequestAuth{
		Message: &gloas.BuilderRequestAuth{Data: []byte{0x12, 0x34}, Slot: testSlot},
	}
}

func testBid() *consensusgloas.SignedExecutionPayloadBid {
	return &consensusgloas.SignedExecutionPayloadBid{
		Message: &consensusgloas.ExecutionPayloadBid{
			ParentBlockHash: testParentHash,
			ParentBlockRoot: testParentRoot,
			Slot:            testSlot,
			Value:           5,
		},
	}
}

func newTestService(t *testing.T, handler http.HandlerFunc) client.Service {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	svc, err := buildhttp.New(ctx,
		buildhttp.WithAddress(server.URL),
		buildhttp.WithTimeout(2*time.Second),
		buildhttp.WithLogLevel(zerolog.Disabled),
	)
	require.NoError(t, err)

	return svc
}

func bidOpts() *api.ExecutionPayloadBidOpts {
	return &api.ExecutionPayloadBidOpts{
		Slot:           testSlot,
		ParentHash:     testParentHash,
		ParentRoot:     testParentRoot,
		ProposerPubkey: testPubkey,
		Auth:           testAuth(),
	}
}

func TestExecutionPayloadBid(t *testing.T) {
	bidJSON, err := json.Marshal(testBid())
	require.NoError(t, err)

	bidSSZ, err := testBid().MarshalSSZ()
	require.NoError(t, err)

	wrongSlot := testBid()
	wrongSlot.Message.Slot++
	wrongSlotJSON, err := json.Marshal(wrongSlot)
	require.NoError(t, err)

	wrongParent := testBid()
	wrongParent.Message.ParentBlockHash = phase0.Hash32{0xff}
	wrongParentJSON, err := json.Marshal(wrongParent)
	require.NoError(t, err)

	wrongRoot := testBid()
	wrongRoot.Message.ParentBlockRoot = phase0.Root{0xff}
	wrongRootJSON, err := json.Marshal(wrongRoot)
	require.NoError(t, err)

	tests := []struct {
		name    string
		handler http.HandlerFunc
		nilData bool
		err     string
	}{
		{
			name: "JSON",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Eth-Consensus-Version", "gloas")
				_, _ = w.Write([]byte(`{"version":"gloas","data":` + string(bidJSON) + `}`))
			},
		},
		{
			name: "SSZ",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Eth-Consensus-Version", "gloas")
				_, _ = w.Write(bidSSZ)
			},
		},
		{
			name: "NoBid",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			},
			nilData: true,
		},
		{
			name: "Unauthorized",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":401,"message":"Invalid SignedBuilderRequestAuth: signature verification failed"}`))
			},
			err: "failed with status 401",
		},
		{
			name: "SlotMismatch",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"version":"gloas","data":` + string(wrongSlotJSON) + `}`))
			},
			err: "slot mismatch",
		},
		{
			name: "ParentHashMismatch",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"version":"gloas","data":` + string(wrongParentJSON) + `}`))
			},
			err: "parent hash mismatch",
		},
		{
			name: "ParentRootMismatch",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"version":"gloas","data":` + string(wrongRootJSON) + `}`))
			},
			err: "parent root mismatch",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			svc := newTestService(t, test.handler)

			resp, err := svc.(client.ExecutionPayloadBidProvider).ExecutionPayloadBid(context.Background(), bidOpts())
			if test.err != "" {
				require.ErrorContains(t, err, test.err)

				return
			}

			require.NoError(t, err)

			if test.nilData {
				require.Nil(t, resp.Data)

				return
			}

			require.Equal(t, testBid().Message.Value, resp.Data.Message.Value)
			require.Equal(t, testSlot, resp.Data.Message.Slot)
		})
	}
}

func TestExecutionPayloadBidRequest(t *testing.T) {
	var (
		gotMethod  string
		gotPath    string
		gotHeaders http.Header
		gotBody    []byte
	)

	svc := newTestService(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotHeaders = r.Header
		gotBody, _ = io.ReadAll(r.Body)

		w.WriteHeader(http.StatusNoContent)
	})

	opts := bidOpts()
	opts.Common.Timeout = 1500 * time.Millisecond
	_, err := svc.(client.ExecutionPayloadBidProvider).ExecutionPayloadBid(context.Background(), opts)
	require.NoError(t, err)

	require.Equal(t, http.MethodPost, gotMethod)
	require.Equal(t,
		fmt.Sprintf("/eth/v1/builder/execution_payload_bid/1234/%#x/%#x/%#x", testParentHash[:], testParentRoot[:], testPubkey[:]),
		gotPath)
	require.Equal(t, "gloas", gotHeaders.Get("Eth-Consensus-Version"))
	require.Equal(t, "application/json", gotHeaders.Get("Content-Type"))
	require.Equal(t, "1500", gotHeaders.Get("X-Timeout-Ms"))
	require.NotEmpty(t, gotHeaders.Get("Date-Milliseconds"))

	expectedBody, err := json.Marshal(testAuth())
	require.NoError(t, err)
	require.JSONEq(t, string(expectedBody), string(gotBody))
}

func TestExecutionPayloadBidOptions(t *testing.T) {
	svc := newTestService(t, func(http.ResponseWriter, *http.Request) {
		t.Fatal("unexpected request")
	})
	provider := svc.(client.ExecutionPayloadBidProvider)

	_, err := provider.ExecutionPayloadBid(context.Background(), nil)
	require.ErrorIs(t, err, client.ErrNoOptions)

	noParentHash := bidOpts()
	noParentHash.ParentHash = phase0.Hash32{}
	_, err = provider.ExecutionPayloadBid(context.Background(), noParentHash)
	require.ErrorIs(t, err, client.ErrInvalidOptions)

	noParentRoot := bidOpts()
	noParentRoot.ParentRoot = phase0.Root{}
	_, err = provider.ExecutionPayloadBid(context.Background(), noParentRoot)
	require.ErrorIs(t, err, client.ErrInvalidOptions)

	noPubkey := bidOpts()
	noPubkey.ProposerPubkey = phase0.BLSPubKey{}
	_, err = provider.ExecutionPayloadBid(context.Background(), noPubkey)
	require.ErrorIs(t, err, client.ErrInvalidOptions)

	noAuth := bidOpts()
	noAuth.Auth = nil
	_, err = provider.ExecutionPayloadBid(context.Background(), noAuth)
	require.ErrorIs(t, err, client.ErrInvalidOptions)
}

func TestSubmitBuilderPreferences(t *testing.T) {
	request := &gloas.BuilderPreferencesRequest{
		Preferences: &gloas.BuilderPreferences{MaxExecutionPayment: 12345},
		Auth:        testAuth(),
	}

	var (
		gotMethod  string
		gotPath    string
		gotHeaders http.Header
		gotBody    []byte
		status     = http.StatusAccepted
	)

	svc := newTestService(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotHeaders = r.Header
		gotBody, _ = io.ReadAll(r.Body)

		w.WriteHeader(status)
	})
	submitter := svc.(client.BuilderPreferencesSubmitter)

	err := submitter.SubmitBuilderPreferences(context.Background(), &api.SubmitBuilderPreferencesOpts{
		ProposerPubkey: testPubkey,
		Request:        request,
	})
	require.NoError(t, err)
	require.Equal(t, http.MethodPost, gotMethod)
	require.Equal(t,
		fmt.Sprintf("/eth/v1/builder/builder_preferences/%#x", testPubkey[:]),
		gotPath)
	require.Equal(t, "gloas", gotHeaders.Get("Eth-Consensus-Version"))
	require.Equal(t, "application/json", gotHeaders.Get("Content-Type"))

	expectedBody, err := json.Marshal(request)
	require.NoError(t, err)
	require.JSONEq(t, string(expectedBody), string(gotBody))

	status = http.StatusBadRequest
	err = submitter.SubmitBuilderPreferences(context.Background(), &api.SubmitBuilderPreferencesOpts{
		ProposerPubkey: testPubkey,
		Request:        request,
	})
	require.ErrorContains(t, err, "failed with status 400")

	require.ErrorIs(t, submitter.SubmitBuilderPreferences(context.Background(), nil), client.ErrNoOptions)
	require.ErrorIs(t,
		submitter.SubmitBuilderPreferences(context.Background(), &api.SubmitBuilderPreferencesOpts{ProposerPubkey: testPubkey}),
		client.ErrInvalidOptions)
}

func TestSubmitBeaconBlock(t *testing.T) {
	block := &consensusgloas.SignedBeaconBlock{
		Message: &consensusgloas.BeaconBlock{Slot: testSlot, Body: &consensusgloas.BeaconBlockBody{}},
	}

	var (
		gotMethod  string
		gotPath    string
		gotHeaders http.Header
		status     = http.StatusAccepted
	)

	svc := newTestService(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotHeaders = r.Header

		w.WriteHeader(status)
	})
	submitter := svc.(client.BeaconBlockSubmitter)

	err := submitter.SubmitBeaconBlock(context.Background(), &api.SubmitBeaconBlockOpts{Block: block})
	require.NoError(t, err)
	require.Equal(t, http.MethodPost, gotMethod)
	require.Equal(t, "/eth/v1/builder/beacon_blocks", gotPath)
	require.Equal(t, "gloas", gotHeaders.Get("Eth-Consensus-Version"))
	require.Equal(t, "application/json", gotHeaders.Get("Content-Type"))

	status = http.StatusBadRequest
	err = submitter.SubmitBeaconBlock(context.Background(), &api.SubmitBeaconBlockOpts{Block: block})
	require.ErrorContains(t, err, "failed with status 400")

	require.ErrorIs(t, submitter.SubmitBeaconBlock(context.Background(), nil), client.ErrNoOptions)
	require.ErrorIs(t, submitter.SubmitBeaconBlock(context.Background(), &api.SubmitBeaconBlockOpts{}), client.ErrInvalidOptions)
}
