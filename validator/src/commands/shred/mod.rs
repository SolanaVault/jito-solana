use {
    crate::{
        admin_rpc_service,
        commands::{Result, jito_args},
    },
    clap::{App, Arg, ArgMatches, SubCommand, value_t_or_exit, values_t_or_exit},
    std::path::Path,
};

pub fn shred_receiver_command<'a>() -> App<'a, 'a> {
    SubCommand::with_name("set-shred-receiver-address")
        .about("Set leader-broadcast shred receiver address(es)")
        .arg(jito_args::shred_receiver_address().required(true))
}

pub fn shred_retransmit_receiver_command<'a>() -> App<'a, 'a> {
    SubCommand::with_name("set-shred-retransmit-receiver-address")
        .about("Set TVU retransmit-stage shred receiver address(es)")
        .arg(jito_args::shred_retransmit_receiver_address().required(true))
}

pub fn shred_retransmit_receiver_fast_command<'a>() -> App<'a, 'a> {
    SubCommand::with_name("set-shred-retransmit-receiver-address-fast")
        .about("Set fast TVU ingress data-shred receiver address(es)")
        .arg(
            Arg::with_name("shred_retransmit_receiver_address_fast")
                .long("shred-retransmit-receiver-address-fast")
                .value_name("SHRED_RETRANSMIT_RECEIVER_ADDRESS_FAST")
                .takes_value(true)
                .help(
                    "Validator will mirror unverified TVU ingress data shreds to these addresses \
                     immediately after each receive syscall. Coding and repair shreds are not \
                     mirrored. Accepts comma-separated ip:port or host:port entries. Hostnames \
                     resolve to IPv4 addresses only. Up to 32 unique addresses are allowed. Set \
                     to empty string to disable.",
                )
                .required(true),
        )
}

pub fn set_shred_receiver_execute(
    subcommand_matches: &ArgMatches,
    ledger_path: &Path,
) -> Result<()> {
    let addr = values_t_or_exit!(subcommand_matches, "shred_receiver_address", String).join(",");
    let admin_client = admin_rpc_service::connect(ledger_path);
    admin_rpc_service::runtime()
        .block_on(async move { admin_client.await?.set_shred_receiver_address(addr).await })?;
    Ok(())
}

pub fn set_shred_retransmit_receiver_execute(
    subcommand_matches: &ArgMatches,
    ledger_path: &Path,
) -> Result<()> {
    let addr = values_t_or_exit!(
        subcommand_matches,
        "shred_retransmit_receiver_address",
        String
    )
    .join(",");
    let admin_client = admin_rpc_service::connect(ledger_path);
    admin_rpc_service::runtime().block_on(async move {
        admin_client
            .await?
            .set_shred_retransmit_receiver_address(addr)
            .await
    })?;
    Ok(())
}

pub fn set_shred_retransmit_receiver_fast_execute(
    subcommand_matches: &ArgMatches,
    ledger_path: &Path,
) -> Result<()> {
    let addr = value_t_or_exit!(
        subcommand_matches,
        "shred_retransmit_receiver_address_fast",
        String
    );
    let admin_client = admin_rpc_service::connect(ledger_path);
    admin_rpc_service::runtime().block_on(async move {
        admin_client
            .await?
            .set_shred_retransmit_receiver_address_fast(addr)
            .await
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shred_retransmit_receiver_fast_command() {
        let addresses = "127.0.0.1:9001,127.0.0.1:9002";
        let matches = shred_retransmit_receiver_fast_command().get_matches_from(vec![
            "set-shred-retransmit-receiver-address-fast",
            "--shred-retransmit-receiver-address-fast",
            addresses,
        ]);

        assert_eq!(
            matches.value_of("shred_retransmit_receiver_address_fast"),
            Some(addresses)
        );
    }
}
