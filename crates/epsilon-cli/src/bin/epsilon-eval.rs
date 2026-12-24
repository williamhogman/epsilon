use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    epsilon_cli::eval::run_eval_cli().await
}
