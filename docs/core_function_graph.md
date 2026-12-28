# Core Functionality Call Graph (`dapr_ledger`)

Function call graph of the core protocol, verification, state-machine, and runtime modules in `src/dapr_ledger/`:

```mermaid
flowchart TD
    subgraph registry["registry.py (Runtime and Background Loops)"]
        rt_cfg["LedgerRuntime.configure / create"]
        rt_get["LedgerRuntime.get_ledger"]
        wake["OutboxWake: _OutboxWake.record / wait / take_target_streams"]
        bw_loop["BackgroundWorker._outbox_loop / _loop / _run_outbox_tick / _bootstrap_ledger"]
        bw_op["BackgroundWorker._run_op"]
        rt_cfg --> bw_loop
        rt_get --> bw_loop
        bw_loop --> wake
        bw_loop --> bw_op
    end

    subgraph ledger["ledger.py (Producer API)"]
        l_append["Ledger.append / best_effort_append -> _append_prepared"]
        l_flush["Ledger.flush"]
        l_att["Ledger.publish_head_attestation"]
        l_snap["Ledger.create_snapshot / _sign_snapshot"]
        l_read["Ledger.get_latest / get_history / iter_history / verify_stream / verify_all"]
        l_snap --> l_read
    end

    subgraph stream_verifier["stream_verifier.py (Chain Verification & High-Water Marks)"]
        sv_commit["StreamVerifier.commit_append / _verify_append_base"]
        sv_read["StreamVerifier.get_latest / get_history / iter_history / verify_stream / verify_all"]
        sv_docs["StreamVerifier._verify_docs / _verify_incremental_tail"]
        sv_guard["StreamVerifier.guard_heads"]
        sv_commit --> sv_docs
        sv_read --> sv_docs
        sv_read --> sv_guard
    end

    subgraph policy["policy.py (Producer Chain Reset Seal)"]
        pol_seal["ProducerChainResetSeal.enforce"]
        pol_insp["ProducerChainResetInspector.inspect"]
        pol_step["step_chain_reset_policy"]
        pol_seal --> pol_step
        pol_insp --> pol_step
    end

    subgraph outbox["outbox.py (Outbox Drainer & Lease Cache)"]
        ob_drain["Outbox.drain / _acquire_leases"]
        ob_ev["stored_entry_to_event"]
        ob_drain --> ob_ev
    end

    subgraph worm_state["worm_state.py (Authoritative WORM Stream State)"]
        ws_res["resolve_worm_stream (read-only)"]
        ws_heal["heal_worm_stream (write-back)"]
        ws_commit["commit_checkpoint / recover_existing_checkpoint"]
        ws_halt["persist_halted_cursor"]
        ws_tip["_scan_worm_tip O(log N)"]
        ws_list["resolve_authoritative_cursors"]
        ws_res --> ws_tip
        ws_heal --> ws_tip
    end

    subgraph checkpoint["checkpoint.py (WORM Checkpoint Receiver)"]
        cp_in["CheckpointReceiver.handle_bytes / handle_event / process_raw_event / process_head_attestation"]
        cp_run["CheckpointReceiver._run_incoming"]
        cp_sm["CheckpointReceiver._apply_state_machine"]
        cp_empty["CheckpointReceiver._handle_empty_stream"]
        cp_pers["CheckpointReceiver._persist_checkpoint_and_cursor"]
        cp_gap["CheckpointReceiver._defer_version_gap"]
        cp_inc["CheckpointReceiver._drop_with_incident"]

        cp_in --> cp_run
        cp_run --> cp_sm
        cp_run --> cp_inc
        cp_sm --> cp_empty
        cp_sm --> cp_pers
        cp_sm --> cp_gap
        cp_sm --> cp_inc
        cp_empty --> cp_pers
        cp_empty --> cp_gap
        cp_empty --> cp_inc
    end

    subgraph incidents["incidents.py (Incidents, Gap Timeouts & Metrics)"]
        inc_rec["IncidentTracker.record_incident"]
        inc_gap["IncidentTracker.defer_entry_gap / check_gap_timeout"]
        inc_heal["IncidentTracker.heal_stream"]
        inc_met["IncidentTracker.build_metrics_summary"]
        inc_gap --> inc_rec
    end

    subgraph attestation["attestation.py (Head Attestation Evaluator)"]
        att_apply["AttestationEvaluator.apply"]
        att_chk["AttestationEvaluator.check_head / check_missing_stream"]
        att_apply --> att_chk
    end

    subgraph receiver_policy["receiver_policy.py (Receiver Chain Reset Seal)"]
        rpol_seal["ReceiverChainResetSeal.allows_entry_chain_reset / allows_chain_reset / sync_seals"]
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
        sch_s["schema.LedgerSchema / extract_schema_version / UnregisteredSchemaVersionError"]
        al_pol["allowlist.AllowlistPolicy (is_authorized, expected_start_version)"]
        sig_s["signing.Signer / LocalSigner / NoopSigner"]
        sig_k["signing.KeyResolver / LocalPemKeyResolver / NoopKeyResolver"]
        int_l["_internal.KeyedAsyncLock / FailClosedReloader / normalize_timestamp / utc_now_iso / parse_utc_timestamp"]
        pub_p["publisher.EventPublisher / DaprEventPublisher.publish"]
        http_c["dapr_http.DaprHttpClient.publish"]
        st_l["storage.LedgerStorage + Entry codec (inspect_stored_entry, stored_entry_to_dict, extract_stored_head, iter_chain_reset_candidates, checkpoint_to_stored_entry)"]
        st_c["storage.WormStreamReader / WormLedgerReader / CheckpointStorage (incl. put_ledger_policy_if_absent / get_ledger_policy)"]
    end

    %% Cross-module calls
    rt_get --> l_append
    bw_op --> l_flush
    bw_op --> l_att
    l_append --> wake
    l_append --> pol_seal
    l_append --> sv_commit
    l_append --> v_cdig
    l_append --> sig_s
    l_append --> st_l
    l_append --> l_snap
    l_flush --> pol_seal
    l_flush --> ob_drain
    l_att --> pol_seal
    l_att --> v_cdig
    l_att --> sig_s
    l_att --> pub_p
    l_att --> sv_guard
    l_read --> pol_seal
    l_read --> sv_read
    l_snap --> v_cdig
    l_snap --> sig_s
    l_snap --> st_l

    sv_commit --> st_l
    sv_read --> v_snap
    sv_docs --> v_chain
    sv_guard --> st_l
    pol_seal --> st_l
    pol_seal --> sig_s
    pol_seal --> v_cdig
    ob_drain --> st_l
    ob_drain --> pub_p

    cp_in --> v_in
    cp_in --> v_ine
    cp_in --> v_ina
    cp_run --> att_apply
    cp_run --> int_l
    cp_sm --> inc_heal
    cp_sm --> rpol_seal
    cp_sm --> v_cph
    cp_sm --> al_pol
    cp_empty --> al_pol
    cp_empty --> rpol_seal
    cp_pers --> v_cph
    cp_pers --> ws_commit
    cp_gap --> inc_gap
    cp_inc --> inc_rec

    inc_rec --> ws_halt
    inc_rec --> st_c
    inc_heal --> ws_heal
    inc_met --> ws_list
    att_apply --> ws_list
    att_chk --> rpol_seal
    att_chk --> inc_rec
    att_chk --> inc_gap
    rpol_seal --> pol_step
    rpol_seal --> ws_res
    rpol_seal --> ws_list
    rpol_seal --> al_pol
    rpol_seal --> st_c

    ws_res --> st_c
    ws_heal --> st_c
    ws_commit --> st_c
    ws_commit --> v_cph
    ws_halt --> st_c
    ws_list --> st_c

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

## Module Dependency Notes

- **Clean DAG:** All modules under `src/dapr_ledger/` form a directed acyclic graph with zero circular imports (the only function-local import is `dapr_ledger.azure` inside [reference/config.py](../src/dapr_ledger/reference/config.py) so Azure SDK extras stay optional).
- **Layering boundaries:** Core modules do not import backend/framework adapters or `dapr_ledger.reference`, and [storage.py](../src/dapr_ledger/storage.py) depends only on leaf core modules ([_internal.py](../src/dapr_ledger/_internal.py), [errors.py](../src/dapr_ledger/errors.py), [models.py](../src/dapr_ledger/models.py)).
