use crate::extractors::cap_value_bytes;

#[test]
fn an_extracted_value_is_capped_in_bytes_on_a_character_boundary() {
    // `€` is three bytes, so the 65,536th byte falls inside a character.
    let capped = cap_value_bytes("€".repeat(22_000));
    assert_eq!(capped.len(), 65_535);
    assert_eq!(capped.chars().count(), 21_845);
    // A value within the cap is returned as it is.
    assert_eq!(cap_value_bytes("abc".to_string()), "abc");
}
