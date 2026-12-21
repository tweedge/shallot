fn service_name() -> &'static str {
    "shallot"
}

fn main() {
    println!("{}: supervisor scaffold", service_name());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_is_shallot() {
        assert_eq!(service_name(), "shallot");
    }
}
