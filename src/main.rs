use std::process::ExitCode;

fn main() -> ExitCode {
    let config = match shallot::config::Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("shallot: configuration error: {err}");
            return ExitCode::from(shallot::supervisor::EXIT_SETUP);
        }
    };

    ExitCode::from(shallot::supervisor::run(&config))
}
