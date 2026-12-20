//! Check values that qsh -G omits. Run in a new empty directory, see the audit.
use qsh::client::{config::Sources, copy::Location, Target};
use std::io::Write;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let home = std::env::current_dir()?;
    if home.read_dir()?.next().is_some() {
        return Err("run in an empty temporary directory".into());
    }
    let file = home.join("ssh.conf");
    let mut config = std::fs::File::create_new(&file)?;
    writeln!(config, "RemoteCommand echo demo")?;
    drop(config);
    let sources = Sources {
        full: true,
        ssh_config: Some(file),
        overrides: [
            "RemoteCommand none",
            "IdentityAgent $DEMO_SOCKET",
            "SetEnv ONE=1",
            "SetEnv TWO=2",
            "ServerAliveInterval 5",
            "ServerAliveCountMax 0",
            "IdentityFile /tmp/key-%p-%n",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        ..Default::default()
    };
    let t = Target::resolve_with("box", None, Some(&home), &sources)?;
    assert_eq!(t.remote_command, None);
    assert_eq!(
        t.identity_agent,
        Some(Some(std::env::var("DEMO_SOCKET")?.into()))
    );
    assert_eq!(t.set_env, [("ONE".to_string(), "1".to_string())]);
    println!("R01 remote command = {:?}", t.remote_command);
    println!("R02 agent = {:?}", t.identity_agent);
    println!("R03 setenv = {:?}", t.set_env);
    let mut confirm = sources.clone();
    confirm.overrides.push("ControlMaster ask".into());
    let error = Target::resolve_with("box", None, Some(&home), &confirm).unwrap_err();
    assert!(error.to_string().contains("confirmation"));
    println!("R04 {error}");
    assert_eq!(t.server_alive, Some((std::time::Duration::from_secs(5), 0)));
    assert_eq!(
        t.identity_files,
        [std::path::PathBuf::from("/tmp/key-22-box")]
    );
    let source = Location::parse("box:report[1]:data");
    assert!(
        matches!(&source, Location::Remote { dest, path } if dest == "box" && path == "report[1]:data")
    );
    println!("R05 heartbeat = {:?}", t.server_alive);
    println!("R06 identity = {:?}", t.identity_files);
    println!("R07 source = {source:?}");
    Ok(())
}
