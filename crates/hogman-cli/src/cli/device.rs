//! Member-initiated `hogman device add` CLI command handler (Unified PO Box).

use super::{CliContext, DeviceCommand, knock};

pub(super) async fn run_device(ctx: &CliContext, action: DeviceCommand) -> anyhow::Result<()> {
    match action {
        DeviceCommand::Add { pen, door_id } => {
            let mut io = knock::StdApproveIo;
            knock::run_pobox_device_add(
                &ctx.state_dir,
                ctx.allow_insecure_http,
                ctx.json,
                pen.as_deref(),
                door_id.as_deref(),
                &mut io,
            )
            .await
            .map(|_| ())
        }
    }
}
