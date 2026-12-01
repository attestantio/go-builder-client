// Copyright © 2024 Attestant Limited.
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

package client

import (
	"context"

	"github.com/attestantio/go-builder-client/api"
	"github.com/attestantio/go-builder-client/spec"
	consensusapi "github.com/attestantio/go-eth2-client/api"
	consensusgloas "github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
)

// Service is the service providing a connection to an MEV relay.
type Service interface {
	// Name returns the name of the builder implementation.
	Name() string

	// Address returns the address of the builder.
	Address() string

	// Pubkey returns the public key of the builder (if any).
	Pubkey() *phase0.BLSPubKey
}

// BuilderBidProvider is the interface for a provider of builder bids.
type BuilderBidProvider interface {
	Service

	// BuilderBidProvider obtains a builder bid.
	BuilderBid(ctx context.Context,
		opts *api.BuilderBidOpts,
	) (
		*api.Response[*spec.VersionedSignedBuilderBid],
		error,
	)
}

// ValidatorRegistrationsSubmitter is the interface for a submitter of validator registrations.
type ValidatorRegistrationsSubmitter interface {
	Service

	// SubmitValidatorRegistrations submits validator registrations.
	SubmitValidatorRegistrations(ctx context.Context,
		opts *api.SubmitValidatorRegistrationsOpts,
	) error
}

// UnblindedProposalProvider is the interface for unblinded proposals.
type UnblindedProposalProvider interface {
	Service

	// UnblindProposal unblinds a proposal.
	UnblindProposal(ctx context.Context,
		opts *api.UnblindProposalOpts,
	) (
		*api.Response[*consensusapi.VersionedSignedProposal],
		error,
	)
}

// ExecutionPayloadBidProvider is the interface for a provider of execution payload bids (gloas onwards).
type ExecutionPayloadBidProvider interface {
	Service

	// ExecutionPayloadBid obtains an execution payload bid.
	// If the builder has no bid the response data is nil.
	ExecutionPayloadBid(ctx context.Context,
		opts *api.ExecutionPayloadBidOpts,
	) (
		*api.Response[*consensusgloas.SignedExecutionPayloadBid],
		error,
	)
}

// BuilderPreferencesSubmitter is the interface for a submitter of builder preferences (gloas onwards).
type BuilderPreferencesSubmitter interface {
	Service

	// SubmitBuilderPreferences submits builder preferences.
	SubmitBuilderPreferences(ctx context.Context,
		opts *api.SubmitBuilderPreferencesOpts,
	) error
}

// BeaconBlockSubmitter is the interface for a submitter of signed beacon blocks to a builder (gloas onwards).
type BeaconBlockSubmitter interface {
	Service

	// SubmitBeaconBlock submits a signed beacon block.
	SubmitBeaconBlock(ctx context.Context,
		opts *api.SubmitBeaconBlockOpts,
	) error
}
