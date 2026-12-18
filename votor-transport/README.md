# Reward vote delivery

The voting service first sends new notarize and skip votes to the leader
scheduled for `vote_slot + 8` and then broadcasts them. The transport can
retry the same signed vote within its delivery window. Finalization, expiry,
standstill and identity changes retire pending retries. Fresh traffic takes
precedence over retries. Local send counters cannot establish remote receipt.

## Endpoint recovery

The validator can look for a replacement address after an identity mismatch
or repeated reward-leader handshake timeouts. To enable discovery, supply
up to four comma-separated trusted RPC URLs in `SOLANA_VOTOR_RECOVERY_RPC_URLS`
before startup. External discovery is disabled by default. RPC responses
provide candidate gossip addresses. The validator checks signed contact
information and the transport authenticates the peer before using a new
connection.

## Validation

Exercise packet loss, reconnects, expired votes, changes of identity and
queued traffic on a test cluster. Compare aggregate `votor_datagram_client`
counters for retries, expirations, queue delays and rate limits with the
observed certificate outcomes.
