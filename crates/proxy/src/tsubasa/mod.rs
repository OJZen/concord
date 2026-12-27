mod carrier;
mod codec;
mod fec;
mod kem;
mod link;
mod obfs;
mod secure;
mod sizing;
mod stream;
mod stream_wire;
mod stripe;
#[cfg(test)]
mod tests;
mod udp;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession, Tasks,
    Underlay,
};
use concord_config::proxy::{ProxyDef, TsubasaOpts};
use tokio::sync::OnceCell;

use self::carrier::Carrier;
use self::link::Link;
use self::secure::{Password, STREAMS};
use crate::ctx::{BuildCtx, BuildError};
use crate::node::{Egress, info};
use crate::session_slot::SessionSlot;

struct Tsubasa {
    info: OutboundInfo,
    egress: Egress,
    server: Address,
    password: Arc<str>,
    obfs: bool,
    psk: OnceCell<Password>,
    session: SessionSlot<Link>,
    tasks: Tasks,
}

impl Tsubasa {
    async fn connect_session(&self, cx: &DialCx<'_>) -> io::Result<Arc<Link>> {
        let password = self
            .psk
            .get_or_try_init(|| async {
                let password = self.password.clone();
                self.tasks
                    .spawn_blocking(move || Password::derive(password.as_bytes()))
                    .await
                    .map_err(io::Error::other)?
            })
            .await?;
        let envelope = self
            .obfs
            .then(|| obfs::Envelope::new(password.envelope_key().as_ref()))
            .transpose()?;
        let mut wire = Carrier::open(cx, &self.egress, &self.server, envelope).await?;
        let (keys, capabilities) = wire.handshake(password).await?;
        if capabilities & STREAMS == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Tsubasa server does not support TCP streams",
            ));
        }
        Ok(Link::start(wire, keys, capabilities, &self.tasks))
    }

    async fn session(&self, cx: &DialCx<'_>) -> io::Result<Arc<Link>> {
        let connect = self.session.offer(
            cx,
            Link::usable,
            async |cx| self.connect_session(cx).await,
            |link| link.close(),
        );
        match cx.remaining() {
            Some(wait) => tokio::time::timeout(wait, connect)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?,
            None => connect.await,
        }
    }
}

#[async_trait]
impl Outbound for Tsubasa {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> Underlay<'_> {
        self.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, target: &Address) -> io::Result<BoxStream> {
        stream::open(&self.session(cx).await?, target, &self.tasks).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.info.udp {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        udp::associate(&self.session(cx).await?, hint, &self.tasks).await
    }

    fn multi_destination_udp(&self) -> bool {
        false
    }

    fn reset_sessions(&self) {
        if let Some(link) = self.session.reset() {
            link.close();
        }
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &TsubasaOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    if opts.password.is_empty() || opts.server.is_empty() || opts.port == 0 {
        return Err(BuildError::invalid(
            "Tsubasa requires a server, port and password",
        ));
    }
    let egress = Egress::new(&def.name, &def.common);
    Ok(Arc::new(Tsubasa {
        info: info(
            egress.name().clone(),
            OutboundKind::Tsubasa,
            &opts.server,
            opts.port,
            def.common.udp,
        ),
        egress,
        server: Address::new(&opts.server, opts.port),
        password: Arc::from(opts.password.as_str()),
        obfs: opts.obfs,
        psk: OnceCell::new(),
        session: SessionSlot::default(),
        tasks: ctx.tasks.clone(),
    }))
}
