use std::time::Duration;

const DEFAULT_INTERVAL_SECONDS: u32 = 1;

#[derive(Debug, PartialEq)]
pub(crate) struct Selection {
    requested: bool,
    interval_seconds: u32,
    interval_explicit: bool,
    ttl_ms: Option<u64>,
    timeout: Option<Duration>,
}

impl Default for Selection {
    fn default() -> Self {
        Self {
            requested: false,
            interval_seconds: DEFAULT_INTERVAL_SECONDS,
            interval_explicit: false,
            ttl_ms: None,
            timeout: None,
        }
    }
}

impl Selection {
    pub(crate) fn set_option(&mut self, name: &str, value: &str) -> Result<(), &'static str> {
        match name {
            "--remote-progress-interval" => {
                self.interval_seconds = parse_range(
                    value,
                    1,
                    60,
                    "remote progress interval must be an integer from 1 to 60 seconds",
                )? as u32;
                self.interval_explicit = true;
            }
            "--remote-progress-ttl-ms" => {
                self.ttl_ms = Some(parse_range(
                    value,
                    100,
                    86_400_000,
                    "remote progress TTL must be an integer from 100 to 86400000 milliseconds",
                )?);
            }
            "--remote-progress-timeout" => {
                self.timeout = Some(Duration::from_secs(parse_range(
                    value,
                    1,
                    86_400,
                    "remote progress timeout must be an integer from 1 to 86400 seconds",
                )?));
            }
            _ => unreachable!("remote progress option"),
        }
        Ok(())
    }

    pub(crate) fn request(&mut self) {
        self.requested = true;
    }

    pub(crate) fn validate(&self, wait: bool) -> Result<(), &'static str> {
        if !self.requested
            && (self.interval_explicit || self.ttl_ms.is_some() || self.timeout.is_some())
        {
            return Err("remote progress options require --remote-progress");
        }
        if self.requested && wait && self.timeout.is_some() {
            return Err("--remote-progress-timeout is not valid with --wait");
        }
        Ok(())
    }

    pub(crate) const fn requested(&self) -> bool {
        self.requested
    }

    pub(crate) const fn interval_ms(&self) -> u32 {
        self.interval_seconds * 1_000
    }

    pub(crate) fn interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.interval_seconds))
    }

    pub(crate) const fn ttl_ms(&self) -> Option<u64> {
        self.ttl_ms
    }

    pub(crate) const fn timeout(&self) -> Option<Duration> {
        self.timeout
    }
}

fn parse_range(
    value: &str,
    minimum: u64,
    maximum: u64,
    error: &'static str,
) -> Result<u64, &'static str> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse::<u64>().ok())
        .flatten()
        .filter(|value| (minimum..=maximum).contains(value))
        .ok_or(error)
}
