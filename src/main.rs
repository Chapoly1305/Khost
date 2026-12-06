#[macro_use]
pub mod nn_profile;

use clap::{App, Arg};
use std::{env, path::PathBuf};
use std::{ffi::CString, fs::metadata, path::Path};

use libafl::{
    bolts::{
        launcher::Launcher,
        os::Cores,
        shmem::{ShMem, ShMemProvider, StdShMemProvider},
        AsMutSlice, AsSlice,
    },
    events::EventConfig,
    executors::ExitKind,
    inputs::{BytesInput, HasTargetBytes},
    monitors::MultiMonitor,
    state::StdState,
    Error,
};

// #[link(name = "engine-debug", kind = "static")]
#[link(name = "engine", kind = "static")]
extern "C" {
    fn init_execution(config_path: *const u8, working_path: *const u8) -> bool;
    fn reset_execution(input: *const u8, length: usize) -> bool;
    fn start_execution(timeout: i32) -> i32;
}

pub fn main() {
    let options = App::new("KVM for MCU")
        .version("1.0.0")
        .about("Speed up MCU firmware rehosting with KVM native running.")
        .arg(
            Arg::with_name("config")
                .short("b")
                .long("config")
                .value_name("CONFIG")
                .help("Sets path config")
                .required(true)
                .takes_value(true),
        )
        .arg(
            Arg::with_name("input")
                .short("i")
                .long("input_file")
                .value_name("INPUT")
                .help("Specifies path to input file/directory")
                .required(false)
                .takes_value(true),
        )
        .arg(
            Arg::with_name("dir")
                .short("d")
                .long("working_dir")
                .value_name("DIR")
                .help("working dir of the fuzzer")
                .required(false)
                .takes_value(true),
        )
        .arg(
            Arg::with_name("fuzz")
                .short("f")
                .long("fuzz")
                .help("Starts as fuzzer")
                .required(false),
        )
        .arg(
            Arg::with_name("token-file")
                .short("t")
                .long("token-file")
                .value_name("TOKENS")
                .help("Specifies path to file with token dictionary")
                .required(false)
                .takes_value(true),
        )
        .arg(
            Arg::with_name("cores")
                .short("c")
                .long("cores")
                .value_name("CORES")
                .help("Specifies the CPU IDs used for fuzzing, e.g., '1,2-4,6' or 'all'")
                .required(false)
                .takes_value(true),
        )
        .arg(
            Arg::with_name("broker-port")
                .short("p")
                .long("broker-port")
                .value_name("PORT")
                .help("Specifies the port the LibAFL broker is running on (default: 1337)")
                .required(false)
                .takes_value(true),
        )
        .get_matches();

    let broker_port: u16 = if options.is_present("broker-port") {
        options
            .value_of("broker-port")
            .unwrap()
            .parse::<u16>()
            .unwrap()
    } else {
        1337
    };

    let cores: Cores = if options.is_present("cores") {
        println!("{:?}", options.value_of("cores"));
        Cores::from_cmdline(options.value_of("cores").unwrap()).unwrap()
    } else {
        Cores::from(vec![2_usize, 3_usize])
    };

    // fuzzware model path of the firmware
    let config_path = options.value_of("config").unwrap();
    assert_eq!(Path::new(config_path).is_file(), true);
    let config_path = CString::new(config_path).expect("Failed to get config path");

    // set working dir
    let current_dir = env::current_dir().unwrap();
    let working_dir = if options.is_present("dir") {
        options.value_of("dir").unwrap()
    } else {
        current_dir.to_str().unwrap()
    };
    let working_path = CString::new(working_dir).expect("Failed to get working path");
    assert_eq!(Path::new(working_dir).is_dir(), true);

    // get input dir
    let input_opt = options.value_of("input");
    let default_dir = PathBuf::from(working_dir).join(PathBuf::from("./corpus"));
    let input_dir: &str;
    if let Some(input_val) = input_opt {
        input_dir = input_val;
    } else {
        input_dir = default_dir.to_str().unwrap();
    }

    // The default, OS-specific privider for shared memory
    let global_shmem_provider = StdShMemProvider::new().unwrap();

    // output monitor
    let monitor = MultiMonitor::new(|s| println!("{}", s));

    // shared near-native fuzz client (nn_profile.rs, identical in the SAFIREFUZZ fork, wiki EMU-3069)
    let token_file = options.value_of("token-file");
    let mut run_client = |state: Option<StdState<_, _, _, _, _>>, restarting_mgr, core: usize| {
        // check input directory
        let md = metadata(input_dir).expect("Failed to read specified Input directory");
        if !md.is_dir() {
            panic!("Specified Input Option does not seem to be a directory")
        }

        const MAP_SIZE: usize = 1 << 16;
        // the coverage map shared with the engine (AFL-style shmem, read by en_board_full.cpp)
        let mut shmem_provider = StdShMemProvider::new().unwrap();
        let shmem = shmem_provider.new_shmem(MAP_SIZE).unwrap();
        let shmem = Box::leak(Box::new(shmem));
        shmem.write_to_env("__AFL_SHM_ID").unwrap();
        let shmem_buf = shmem.as_mut_slice();

        // init engine (it attaches the map from __AFL_SHM_ID)
        unsafe {
            if !init_execution(
                config_path.as_bytes_with_nul().as_ptr(),
                working_path.as_bytes_with_nul().as_ptr(),
            ) {
                panic!("Failed to init board");
            }
        }
        println!("[*] INIT BOARD FINISH");

        // the engine's own alarm (setitimer, microseconds) is the effective timeout; the
        // TimeoutExecutor uses the same ITIMER_REAL and is overridden by it
        let timeout_us = (nn_profile::timeout_ms() * 1000) as i32;
        nn_fuzz_client!(
            state,
            restarting_mgr,
            core,
            shmem_buf,
            MAP_SIZE,
            |input: &BytesInput| {
                let target = input.target_bytes();
                let buf = target.as_slice();
                unsafe {
                    if !reset_execution(buf.as_ptr(), buf.len()) {
                        return ExitKind::Crash;
                    }
                    nn_profile::exit_kind(start_execution(timeout_us))
                }
            },
            input_dir,
            PathBuf::from(working_dir),
            token_file,
            {
                println!("[*] STARTING FUZZER");
            }
        )
    };

    println!("[*] BUILDING FUZZER");
    match Launcher::builder()
        .shmem_provider(global_shmem_provider)
        .configuration(EventConfig::from_name("default"))
        .monitor(monitor)
        .run_client(&mut run_client)
        .cores(&cores)
        .broker_port(broker_port)
        .stdout_file(nn_profile::client_stdout())
        .build()
        .launch()
    {
        Ok(()) => (),
        Err(Error::ShuttingDown) => println!("Fuzzing stopped by user. Good bye."),
        Err(err) => panic!("Failed to run launcher: {:?}", err),
    }
}
