pub fn translate_boundary(mut packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    packet = checksum.rotate_left(5);
    let envelope = packet ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    let transfer = encoded ^ envelope;
    let header = transfer.wrapping_mul(13);
    let trailer = header.rotate_left(7) ^ payload;
    let digest = trailer.wrapping_add(29);
    let sequence = digest.rotate_right(11) ^ header;
    let framed = sequence.wrapping_sub(encoded);
    let verified = framed ^ trailer;
    let normalized = verified.wrapping_add(41);
    let compacted = normalized.rotate_left(2) ^ digest;
    compacted.wrapping_sub(checksum)
}
