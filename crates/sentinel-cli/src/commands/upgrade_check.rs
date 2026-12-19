//! Verify contract WASM hashes against a deterministic fleet lockfile.

use std::fs;
use std::io::Write;
use std::path::Path;

use sentinel_core::adapters::{
    derive_contract_code_key, derive_contract_instance_key, extract_wasm_hash_from_instance_entry,
    format_contract_code_hash, parse_contract_id, SorobanRpcClient,
};
use sentinel_core::domain::{
    compare_contract_upgrade_locks, ContractCodeLock, ContractUpgradeLock,
};
use sentinel_core::ports::LedgerReader;
use serde::Serialize;

use crate::args::UpgradeCheckArgs;
use crate::commands::scan::{EXIT_INVALID_ARGS, EXIT_RPC_FAILURE};
use crate::config::load_manifest;

#[derive(Serialize)]
struct UpgradeCheckReport {
    lockfile: String,
    contracts: Vec<sentinel_core::domain::ContractUpgradeDiff>,
}

pub async fn run_upgrade_check(args: UpgradeCheckArgs) -> i32 {
    let rpc_env = std::env::var("SOROBAN_RPC_URL").ok();
    let fleet = match load_manifest(&args.config, rpc_env.as_deref()) {
        Ok(fleet) => fleet,
        Err(error) => { eprintln!("Error: invalid fleet config: {error}"); return EXIT_INVALID_ARGS; }
    };
    if args.init && args.lockfile.exists() {
        eprintln!("Error: lockfile already exists; use --update to replace it");
        return EXIT_INVALID_ARGS;
    }
    let client = SorobanRpcClient::new(fleet.rpc_url);
    let mut live = Vec::with_capacity(fleet.contracts.len());
    for contract in &fleet.contracts {
        match read_live_code(&client, &contract.request.contract_id_strkey).await {
            Ok(entry) => live.push(entry),
            Err(error) => { eprintln!("Error: {error}"); return EXIT_RPC_FAILURE; }
        }
    }
    live.sort_by(|left, right| left.contract_id.cmp(&right.contract_id));
    if args.init || args.update {
        let lock = ContractUpgradeLock { version: 1, contracts: live.clone() };
        if let Err(error) = write_lockfile(&args.lockfile, &lock) {
            eprintln!("Error: {error}"); return EXIT_INVALID_ARGS;
        }
        println!("Wrote {} contract entries to {}", lock.contracts.len(), args.lockfile.display());
        return 0;
    }
    let pinned = match read_lockfile(&args.lockfile) {
        Ok(lock) if lock.version == 1 => lock,
        Ok(_) => { eprintln!("Error: unsupported lockfile version"); return EXIT_INVALID_ARGS; }
        Err(error) => { eprintln!("Error: {error}"); return EXIT_INVALID_ARGS; }
    };
    let rows = compare_contract_upgrade_locks(&pinned.contracts, &live);
    let failed = rows.iter().any(|row| row.status != "match" && row.status != "sac");
    let report = UpgradeCheckReport { lockfile: args.lockfile.display().to_string(), contracts: rows };
    if args.format == "json" {
        match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(error) => { eprintln!("Error: could not serialize report: {error}"); return EXIT_INVALID_ARGS; }
        }
    } else {
        println!("Contract WASM lock check");
        for row in &report.contracts {
            println!("{}  {}  pinned={}  live={}  sac={}", row.status, row.contract_id, row.pinned_wasm_hash.as_deref().unwrap_or("-"), row.live_wasm_hash.as_deref().unwrap_or("-"), row.sac);
        }
    }
    if failed { 1 } else { 0 }
}

async fn read_live_code(client: &SorobanRpcClient, contract_id: &str) -> Result<ContractCodeLock, String> {
    let id = parse_contract_id(contract_id).map_err(|error| error.to_string())?;
    let instance_key = derive_contract_instance_key(&id).map_err(|error| error.to_string())?;
    let entries = client.get_ledger_entries(&[instance_key.clone()]).await.map_err(|error| error.to_string())?;
    let instance = entries.iter().find(|entry| entry.key_xdr_base64 == instance_key);
    let Some(instance) = instance else {
        return Ok(ContractCodeLock { contract_id: contract_id.to_owned(), wasm_hash: None, sac: false });
    };
    let wasm_hash = extract_wasm_hash_from_instance_entry(&instance.entry_xdr_base64).map_err(|error| error.to_string())?;
    let Some(wasm_hash) = wasm_hash else {
        return Ok(ContractCodeLock { contract_id: contract_id.to_owned(), wasm_hash: None, sac: true });
    };
    let code_key = derive_contract_code_key(&wasm_hash).map_err(|error| error.to_string())?;
    let code_entries = client.get_ledger_entries(&[code_key.clone()]).await.map_err(|error| error.to_string())?;
    let has_code = code_entries.iter().any(|entry| entry.key_xdr_base64 == code_key);
    Ok(ContractCodeLock {
        contract_id: contract_id.to_owned(),
        wasm_hash: has_code.then(|| format_contract_code_hash(&wasm_hash)),
        sac: false,
    })
}

fn read_lockfile(path: &Path) -> Result<ContractUpgradeLock, String> {
    let bytes = fs::read(path).map_err(|error| format!("could not read lockfile {}: {error}", path.display()))?;
    if path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("json")) {
        serde_json::from_slice(&bytes).map_err(|error| format!("invalid JSON lockfile: {error}"))
    } else {
        std::str::from_utf8(&bytes).map_err(|error| format!("lockfile is not UTF-8: {error}")).and_then(|source| toml::from_str(source).map_err(|error| format!("invalid TOML lockfile: {error}")))
    }
}

fn write_lockfile(path: &Path, lock: &ContractUpgradeLock) -> Result<(), String> {
    let serialized = if path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("json")) {
        serde_json::to_vec_pretty(lock).map_err(|error| error.to_string())?
    } else {
        toml::to_string_pretty(lock).map_err(|error| error.to_string())?.into_bytes()
    };
    let parent = path.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|error| format!("could not create temporary lockfile: {error}"))?;
    temporary.write_all(&serialized).and_then(|_| temporary.as_file().sync_all()).map_err(|error| format!("could not write lockfile: {error}"))?;
    temporary.persist(path).map_err(|error| format!("could not atomically update lockfile {}: {}", path.display(), error.error))?;
    Ok(())
}
