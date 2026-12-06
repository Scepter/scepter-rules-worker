//! Native CLI for diffing against the JS version:
//! convert <classical|bare> <source> <file>  -> body on stdout, header on stderr
use scepter_conv::{convert, Error, Mode};
use std::io::Write;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mode = if a[1] == "bare" { Mode::Bare } else { Mode::Classical };
    let input = std::fs::read(&a[3]).unwrap();
    let iters: usize = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(0);
    if iters > 0 {
        let mut t = Vec::new();
        for _ in 0..iters {
            let s = std::time::Instant::now();
            let _ = std::hint::black_box(convert(&input, mode, &a[2]));
            t.push(s.elapsed().as_secs_f64() * 1e3);
        }
        t.sort_by(|x, y| x.partial_cmp(y).unwrap());
        eprintln!("native median {:.3} ms", t[t.len() / 2]);
        return;
    }
    match convert(&input, mode, &a[2]) {
        Ok(o) => {
            std::io::stdout().write_all(&o.body[o.start..]).unwrap();
            eprint!("OK\t{}", o.skipped_header);
        }
        Err(Error::Conversion(m)) => eprint!("ERR\t{}", m),
        Err(Error::InvalidUtf8) => eprint!("UTF8"),
    }
}
