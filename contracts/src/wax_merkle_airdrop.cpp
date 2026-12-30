#include <eosio/action.hpp>
#include <eosio/asset.hpp>
#include <eosio/crypto.hpp>
#include <eosio/eosio.hpp>
#include <eosio/system.hpp>
#include <array>
#include <cstring>
#include <string>
#include <tuple>
#include <vector>

using namespace eosio;

/**
 * Educational Merkle-Proof Airdrop contract for WAX / Antelope.
 *
 * Teaches:
 * - Off-chain Merkle tree commitment (32-byte root) instead of storing N whitelist rows in RAM
 * - Domain-separated 40-byte leaf encoding:
 *     sha256(campaign_id_le8 || leaf_index_le8 || claimant_le8 || amount_le8 || symbol_raw_le8)
 * - Sorted-pair internal node hashing: sha256(min(a, b) || max(a, b))
 * - Ultra-RAM-efficient 64-bit bitmap anti-double-claim table (64 claimants per RAM row!)
 * - User-paid RAM on claim() and campaign expiry clawback via closecamp()
 *
 * Educational example — not deployed on mainnet and not audited.
 */
CONTRACT wax_merkle_airdrop : public contract {
public:
    using contract::contract;

    static constexpr size_t MAX_PROOF_DEPTH = 32;

    struct [[eosio::table]] campaign_row {
        uint64_t campaign_id = 0;
        name admin;
        name token_contract;
        symbol token_symbol;
        checksum256 merkle_root{};
        uint64_t remaining = 0;
        uint32_t expires_sec = 0;
        bool active = true;

        uint64_t primary_key() const { return campaign_id; }
    };

    // Scoped by campaign_id. Each row tracks 64 leaf indexes in a single uint64_t bitmap!
    struct [[eosio::table]] claimed_chunk {
        uint64_t chunk_index = 0;
        uint64_t bitmap = 0;

        uint64_t primary_key() const { return chunk_index; }
    };

    using campaigns_table = multi_index<"campaigns"_n, campaign_row>;
    using claimed_table = multi_index<"claimed"_n, claimed_chunk>;

    [[eosio::action]]
    void createcamp(
        uint64_t campaign_id,
        const name& admin,
        const name& token_contract,
        const symbol& token_symbol,
        const checksum256& merkle_root,
        uint32_t expires_sec
    ) {
        require_auth(admin);
        check(is_account(token_contract), "token contract does not exist");
        check(token_symbol.is_valid(), "invalid token symbol");
        check(expires_sec > current_time_point().sec_since_epoch(), "expires_sec must be in the future");

        campaigns_table camps(get_self(), get_self().value);
        check(camps.find(campaign_id) == camps.end(), "campaign_id already exists");

        camps.emplace(admin, [&](auto& c) {
            c.campaign_id = campaign_id;
            c.admin = admin;
            c.token_contract = token_contract;
            c.token_symbol = token_symbol;
            c.merkle_root = merkle_root;
            c.remaining = 0;
            c.expires_sec = expires_sec;
            c.active = true;
        });
    }

    // Fund a campaign by transferring tokens with memo "fund:<campaign_id>".
    [[eosio::on_notify("*::transfer")]]
    void on_transfer(const name& from, const name& to, const asset& quantity, const std::string& memo) {
        if (from == get_self() || to != get_self()) return;
        check(quantity.amount > 0, "funding must be positive");

        const std::string prefix = "fund:";
        check(memo.size() > prefix.size() && memo.compare(0, prefix.size(), prefix) == 0, "memo must be 'fund:<campaign_id>'");
        const uint64_t campaign_id = parse_uint64(memo.substr(prefix.size()));

        campaigns_table camps(get_self(), get_self().value);
        auto it = camps.find(campaign_id);
        check(it != camps.end(), "campaign not found");
        check(it->active, "campaign is not active");
        check(get_first_receiver() == it->token_contract, "unexpected token contract");
        check(quantity.symbol == it->token_symbol, "symbol mismatch");

        const uint64_t amt = static_cast<uint64_t>(quantity.amount);
        check(it->remaining <= static_cast<uint64_t>(asset::max_amount) - amt, "remaining overflow");
        camps.modify(it, same_payer, [&](auto& c) {
            c.remaining += amt;
        });
    }

    // Claimant submits their Merkle proof and pays RAM if opening a new 64-bit bitmap chunk.
    [[eosio::action]]
    void claim(
        uint64_t campaign_id,
        uint64_t leaf_index,
        const name& claimant,
        const asset& quantity,
        const std::vector<checksum256>& proof
    ) {
        require_auth(claimant);
        check(quantity.is_valid() && quantity.amount > 0, "quantity must be positive");
        check(proof.size() <= MAX_PROOF_DEPTH, "proof depth exceeds limit");

        campaigns_table camps(get_self(), get_self().value);
        auto cit = camps.find(campaign_id);
        check(cit != camps.end(), "campaign not found");
        check(cit->active, "campaign is closed");
        check(current_time_point().sec_since_epoch() < cit->expires_sec, "campaign has expired");
        check(quantity.symbol == cit->token_symbol, "symbol mismatch");

        const uint64_t amt = static_cast<uint64_t>(quantity.amount);
        check(cit->remaining >= amt, "insufficient campaign balance");

        // 1. Check and set bitmap bit (anti-double-claim, 64 claims per RAM row).
        const uint64_t chunk_index = leaf_index >> 6;
        const uint64_t bit_mask = 1ULL << (leaf_index & 63ULL);

        claimed_table claimed(get_self(), campaign_id);
        auto bit_it = claimed.find(chunk_index);
        if (bit_it == claimed.end()) {
            claimed.emplace(claimant, [&](auto& row) {
                row.chunk_index = chunk_index;
                row.bitmap = bit_mask;
            });
        } else {
            check((bit_it->bitmap & bit_mask) == 0ULL, "leaf already claimed");
            claimed.modify(bit_it, same_payer, [&](auto& row) {
                row.bitmap |= bit_mask;
            });
        }

        // 2. Recompute leaf hash and walk sorted-pair Merkle proof.
        checksum256 current = hash_leaf(campaign_id, leaf_index, claimant, amt, quantity.symbol.raw());
        for (const auto& sibling : proof) {
            current = hash_pair_sorted(current, sibling);
        }
        check(current == cit->merkle_root, "invalid Merkle proof");

        // 3. Decrement remaining balance and transfer tokens.
        const name token_contract = cit->token_contract;
        camps.modify(cit, same_payer, [&](auto& c) {
            c.remaining -= amt;
        });

        action(
            permission_level{get_self(), "active"_n},
            token_contract,
            "transfer"_n,
            std::make_tuple(get_self(), claimant, quantity, std::string("merkle airdrop claim"))
        ).send();
    }

    // After expires_sec, admin closes the campaign and recovers unclaimed tokens.
    [[eosio::action]]
    void closecamp(uint64_t campaign_id) {
        campaigns_table camps(get_self(), get_self().value);
        auto cit = camps.find(campaign_id);
        check(cit != camps.end(), "campaign not found");
        require_auth(cit->admin);
        check(current_time_point().sec_since_epoch() >= cit->expires_sec, "campaign has not expired yet");

        const uint64_t leftover = cit->remaining;
        const name admin = cit->admin;
        const name token_contract = cit->token_contract;
        const symbol token_symbol = cit->token_symbol;

        camps.modify(cit, same_payer, [&](auto& c) {
            c.remaining = 0;
            c.active = false;
        });

        if (leftover > 0) {
            action(
                permission_level{get_self(), "active"_n},
                token_contract,
                "transfer"_n,
                std::make_tuple(get_self(), admin, asset{static_cast<int64_t>(leftover), token_symbol}, std::string("airdrop expiry reclaim"))
            ).send();
        }
    }

private:
    static void write_le64(char* dst, uint64_t v) {
        for (size_t i = 0; i < 8; ++i) {
            dst[i] = static_cast<char>((v >> (i * 8)) & 0xFFULL);
        }
    }

    static checksum256 hash_leaf(
        uint64_t campaign_id,
        uint64_t leaf_index,
        const name& claimant,
        uint64_t amount,
        uint64_t symbol_raw
    ) {
        char buf[40];
        write_le64(buf + 0, campaign_id);
        write_le64(buf + 8, leaf_index);
        write_le64(buf + 16, claimant.value);
        write_le64(buf + 24, amount);
        write_le64(buf + 32, symbol_raw);
        return sha256(buf, sizeof(buf));
    }

    static checksum256 hash_pair_sorted(const checksum256& a, const checksum256& b) {
        const auto ba = a.extract_as_byte_array();
        const auto bb = b.extract_as_byte_array();
        const bool a_first = std::memcmp(ba.data(), bb.data(), 32) <= 0;
        char buf[64];
        std::memcpy(buf, a_first ? ba.data() : bb.data(), 32);
        std::memcpy(buf + 32, a_first ? bb.data() : ba.data(), 32);
        return sha256(buf, sizeof(buf));
    }

    static uint64_t parse_uint64(const std::string& s) {
        check(!s.empty() && s.size() <= 20, "invalid campaign_id in memo");
        uint64_t val = 0;
        for (char c : s) {
            check(c >= '0' && c <= '9', "campaign_id must be decimal digits");
            const uint64_t digit = static_cast<uint64_t>(c - '0');
            check(val <= (UINT64_MAX - digit) / 10ULL, "campaign_id overflow");
            val = val * 10ULL + digit;
        }
        return val;
    }
};
