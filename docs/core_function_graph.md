# Core Functionality Call Graph (`dapr_ledger`)

Function call graph of the core modules defined in `CORE_SLOC_BUDGET` ([test_sloc.py](../tests/test_sloc.py#L13-L30)):

```mermaid
flowchart TD
    subgraph registry["registry.py (Runtime and Background Loops)"]
        rt_cfg["LedgerRuntime.configure / create"]
        rt_get["LedgerRuntime.get_ledger"]
        bw_loop["BackgroundWorker._loop / _run_tick / _bootstrap_ledger"]
        bw_op["BackgroundWorker._run_op"]
        rt_cfg --> bw_loop
        rt_get --> bw_loop
        bw_loop --> bw_op
    end

    subgraph ledger["ledger.py (Producer, Reads, Audit)"]
        l_append["Ledger.append -> _append_internal"]
        l_base["Ledger._verify_append_base"]
        l_snap["Ledger._sign_snapshot / create_snapshot"]
        l_evt["Ledger._build_event"]
        l_retry["Ledger.retry_unpublished"]
        l_att["Ledger.publish_head_attestation -> _build_attestation"]
        l_latest["Ledger.get_latest"]
        l_hist["Ledger.get_history / iter_history"]
        l_ver["Ledger.verify_stream / verify_all"]
        l_vdocs["Ledger._verify_docs / _verify_incremental_tail"]
        l_guard["Ledger._guard_head / _finish_verified_read"]

        l_append --> l_base
        l_append --> l_snap
        l_append --> l_evt
        l_retry --> l_evt
        l_snap --> l_latest
        l_latest --> l_vdocs
        l_latest --> l_guard
        l_hist --> l_vdocs
        l_hist --> l_guard
        l_ver --> l_vdocs
        l_base --> l_vdocs
        l_att --> l_guard
    end

    subgraph checkpoint["checkpoint.py (WORM Checkpoint Receiver)"]
        cp_in["CheckpointReceiver.handle_bytes / handle_event / process_raw_event / process_head_attestation"]
        cp_run["CheckpointReceiver._run_incoming"]
        cp_sm["CheckpointReceiver._apply_state_machine"]
        cp_empty["CheckpointReceiver._handle_empty_stream"]
        cp_res["CheckpointReceiver._resolve_stream_state"]
        cp_rec["CheckpointReceiver._recover_cursor_if_worm_exists / _fast_forward_stale_cursor / _scan_worm_tip"]
        cp_pers["CheckpointReceiver._persist_checkpoint_and_cursor"]
        cp_gap["CheckpointReceiver._defer_version_gap -> _maybe_record_gap_timeout"]
        cp_inc["CheckpointReceiver._drop_with_incident -> _record_incident -> _persist_halted_cursor"]
        cp_att["CheckpointReceiver._apply_verified_attestation"]
        cp_chk["CheckpointReceiver._check_attested_head / _check_missing_attested_stream -> _check_rollback_skew"]

        cp_in --> cp_run
        cp_run --> cp_sm
        cp_run --> cp_att
        cp_run --> cp_inc
        cp_sm --> cp_res
        cp_res --> cp_rec
        cp_res --> cp_inc
        cp_sm --> cp_empty
        cp_sm --> cp_pers
        cp_sm --> cp_gap
        cp_sm --> cp_inc
        cp_empty --> cp_pers
        cp_empty --> cp_gap
        cp_empty --> cp_inc
        cp_gap --> cp_inc
        cp_att --> cp_chk
        cp_chk --> cp_res
        cp_chk --> cp_inc
        cp_chk --> cp_gap
    end

    subgraph verification["verification.py (Crypto, Chain, Envelope Verification)"]
        v_in["verify_incoming"]
        v_ine["verify_incoming_entry"]
        v_ina["verify_incoming_attestation"]
        v_auth["_authorize_producer"]
        v_chain["verify_chain"]
        v_entry["verify_entry"]
        v_hatt["verify_head_attestation"]
        v_snap["verify_stream_snapshot"]
        v_dig["_verify_digest -> verify_es256_signature"]
        v_cdig["canonical_entry_digest / canonical_attestation_digest / canonical_snapshot_digest"]
        v_cph["compute_checkpoint_hash / checkpoint_matches_event"]

        v_in --> v_ine
        v_in --> v_ina
        v_ine --> v_auth
        v_ine --> v_entry
        v_ina --> v_auth
        v_ina --> v_hatt
        v_chain --> v_entry
        v_entry --> v_cdig
        v_entry --> v_dig
        v_hatt --> v_cdig
        v_hatt --> v_dig
        v_snap --> v_cdig
        v_snap --> v_dig
    end

    subgraph foundation["Core Primitives and Protocols"]
        jcs_c["jcs.canonicalize"]
        al_pol["allowlist.AllowlistPolicy (is_authorized, expected_start_version)"]
        sig_s["signing.Signer / LocalSigner.sign"]
        sig_k["signing.KeyResolver / LocalPemKeyResolver.get_public_key"]
        int_l["_internal.KeyedAsyncLock / FailClosedReloader / normalize_timestamp / utc_now_iso / parse_utc_timestamp"]
        pub_p["publisher.EventPublisher / DaprEventPublisher.publish"]
        http_c["dapr_http.DaprHttpClient.publish"]
        st_l["storage.LedgerStorage + deserialize_stored_entry / validate_append_continuity"]
        st_c["storage.CheckpointStorage + blob/cursor helpers"]
    end

    %% Cross-module calls
    rt_get --> l_append
    bw_op --> l_retry
    bw_op --> l_att

    l_append --> v_cdig
    l_append --> sig_s
    l_append --> st_l
    l_append --> pub_p
    l_append --> int_l
    l_snap --> v_cdig
    l_snap --> sig_s
    l_snap --> st_l
    l_retry --> st_l
    l_retry --> pub_p
    l_att --> v_cdig
    l_att --> sig_s
    l_att --> pub_p
    l_att --> st_l
    l_latest --> v_snap
    l_vdocs --> v_chain
    l_base --> v_chain
    l_guard --> st_l

    cp_in --> v_in
    cp_in --> v_ine
    cp_in --> v_ina
    cp_run --> int_l
    cp_sm --> al_pol
    cp_sm --> v_cph
    cp_empty --> al_pol
    cp_pers --> v_cph
    cp_pers --> st_c
    cp_res --> st_c
    cp_inc --> st_c
    cp_chk --> al_pol

    v_auth --> al_pol
    v_dig --> sig_k
    v_cdig --> jcs_c
    v_cdig --> int_l
    v_cph --> jcs_c
    st_l --> int_l
    al_pol --> int_l
    sig_k --> int_l
    pub_p --> http_c
```

## Notes for AST Circular-Import Tests & SLOC Guard

- **Current module graph is a clean DAG** across all of `src/dapr_ledger/` (zero circular imports; the only function-local import is `dapr_ledger.azure` inside [reference/config.py](../src/dapr_ledger/reference/config.py)).
- **Resolved `storage.py -> verification.py` inversion:** Timestamp helpers (`normalize_timestamp`, `utc_now_iso`, `parse_utc_timestamp`) live in [_internal.py](../src/dapr_ledger/_internal.py) (re-exported from [verification.py](../src/dapr_ledger/verification.py) for backwards compatibility), so [storage.py](../src/dapr_ledger/storage.py) only depends on leaf core modules (`_internal`, `errors`, `models`).
- **SLOC guard status:** Core modules total `4866` SLOC (`MAX_CORE_SLOC = 4866` in [test_sloc.py](../tests/test_sloc.py)). AST circular-import and layering tests live in [test_imports.py](../tests/test_imports.py).
