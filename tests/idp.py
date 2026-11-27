# Copyright 2026 Noel Kirthiraj
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""The mock issuers, for tests (they live with the mock-idp example service)."""

from examples.mock_idp.issuers import EntraTenant, Issuers, OidcIssuer, OktaAuthServer, SpiffeTrustDomain, ec_to_jwk

__all__ = ["EntraTenant", "Issuers", "OidcIssuer", "OktaAuthServer", "SpiffeTrustDomain", "ec_to_jwk"]
