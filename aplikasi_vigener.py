#!/usr/bin/env python3
"""
Program: Vigenere Cipher + Steganografi LSB
Bahasa: Python
Deskripsi:
- Melakukan enkripsi teks dengan algoritma Vigenere Cipher (key default: "mochi")
- Menyisipkan hasil enkripsi ke gambar (LSB pada RGB)
- Dapat melakukan ekstraksi kembali dan dekripsi pesan
- Tidak menggunakan operator modulo (%) atau fungsi enkripsi bawaan
- Tidak menggunakan bytearray, hanya list dan perhitungan manual

Catatan:
- Disarankan gunakan format gambar BMP agar bit LSB tidak rusak oleh kompresi JPEG
- Ukuran gambar minimal 128x128 piksel
"""

from PIL import Image
import os
import sys

# ---------------------------------------------------------------------
# Fungsi Vigenere Encrypt dan Decrypt versi manual tanpa operator %
# ---------------------------------------------------------------------
def vigenere_encrypt_manual(plaintext_bytes: bytes, key_bytes: bytes) -> bytes:
    """
    Fungsi enkripsi Vigenere manual
    - Tidak menggunakan operator %, hanya pengurangan berulang
    - Bekerja pada level byte (0–255)
    """
    if len(key_bytes) == 0:
        raise ValueError("Key tidak boleh kosong.")

    result_list = []  # list untuk menampung hasil enkripsi per byte
    key_len = len(key_bytes)

    for i in range(len(plaintext_bytes)):
        p = plaintext_bytes[i]        # ambil byte plaintext ke-i
        k = key_bytes[i % key_len]    # ambil byte kunci (berulang)
        s = p + k                     # jumlahkan

        # operasi mod 256 manual
        while s >= 256:
            s = s - 256

        result_list.append(s)

    return bytes(result_list)


def vigenere_decrypt_manual(cipher_bytes: bytes, key_bytes: bytes) -> bytes:
    """
    Fungsi dekripsi Vigenere manual
    - Tidak menggunakan operator %
    - Jika hasil negatif, ditambah 256 berulang kali
    """
    if len(key_bytes) == 0:
        raise ValueError("Key tidak boleh kosong.")

    result_list = []
    key_len = len(key_bytes)

    for i in range(len(cipher_bytes)):
        c = cipher_bytes[i]
        k = key_bytes[i % key_len]
        s = c - k

        # operasi mod 256 manual
        while s < 0:
            s = s + 256

        result_list.append(s)

    return bytes(result_list)

# ---------------------------------------------------------------------
# Fungsi bantu untuk ubah integer ↔ bit ↔ byte
# ---------------------------------------------------------------------
def _int_to_32bits(n: int) -> list:
    """Mengubah angka (panjang pesan) menjadi 32 bit biner"""
    bits = []
    for i in range(32):
        # ambil bit dari paling kiri ke kanan (MSB → LSB)
        shift = 31 - i
        bit = (n >> shift) & 1
        bits.append(bit)
    return bits


def _bits_from_bytes(data: bytes) -> list:
    """Mengubah data byte menjadi list bit (0 atau 1)"""
    bits = []
    for b in data:
        for i in range(8):
            bit = (b >> (7 - i)) & 1
            bits.append(bit)
    return bits


def _bytes_from_bits(bits: list) -> bytes:
    """Mengubah list bit kembali menjadi bytes"""
    if len(bits) % 8 != 0:
        raise ValueError("Jumlah bit tidak kelipatan 8.")
    out = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        out.append(val)
    return bytes(out)

# ---------------------------------------------------------------------
# Fungsi utama: EMBED (sisip pesan ke gambar)
# ---------------------------------------------------------------------
def embed_message(image_in_path, image_out_path, message_text, key="mochi"):
    """
    Fungsi untuk:
    1. Mengenkripsi pesan dengan Vigenere Cipher
    2. Menyisipkan hasil enkripsi ke LSB dari gambar RGB
    """

    # Baca gambar
    im = Image.open(image_in_path)
    im = im.convert("RGB")
    width, height = im.size

    if width < 128 or height < 128:
        raise ValueError("Gambar minimal harus berukuran 128x128 piksel.")

    # Ubah teks ke bytes
    plaintext_bytes = message_text.encode("utf-8")
    key_bytes = key.encode("utf-8")

    # Enkripsi manual
    cipher_bytes = vigenere_encrypt_manual(plaintext_bytes, key_bytes)

    # Siapkan bit data yang akan disisipkan
    # 32 bit pertama = panjang pesan terenkripsi (dalam byte)
    header_bits = _int_to_32bits(len(cipher_bytes))
    data_bits = _bits_from_bytes(cipher_bytes)
    all_bits = header_bits + data_bits

    total_bits = len(all_bits)
    kapasitas = width * height * 3  # 3 bit per pixel (R,G,B)

    if total_bits > kapasitas:
        raise ValueError("Pesan terlalu besar untuk dimasukkan ke gambar ini.")

    # Ambil semua pixel gambar
    pixels = list(im.getdata())
    new_pixels = []
    bit_index = 0

    # Sisipkan bit satu per satu ke LSB tiap channel
    for r, g, b in pixels:
        r2, g2, b2 = r, g, b
        if bit_index < total_bits:
            r2 = (r & ~1) | all_bits[bit_index]
            bit_index += 1
        if bit_index < total_bits:
            g2 = (g & ~1) | all_bits[bit_index]
            bit_index += 1
        if bit_index < total_bits:
            b2 = (b & ~1) | all_bits[bit_index]
            bit_index += 1
        new_pixels.append((r2, g2, b2))

    # Simpan gambar baru hasil embedding
    stego = Image.new("RGB", (width, height))
    stego.putdata(new_pixels)
    stego.save(image_out_path)

    print("✅ Embedding selesai!")
    print(f"- Gambar output: {image_out_path}")
    print(f"- Panjang cipher: {len(cipher_bytes)} byte")
    print(f"- Total bit disisipkan: {total_bits} bit")

# ---------------------------------------------------------------------
# Fungsi utama: EXTRACT (ambil pesan dari gambar)
# ---------------------------------------------------------------------
def extract_message(image_path, key="mochi"):
    """
    Fungsi untuk:
    1. Membaca bit LSB dari gambar
    2. Mengambil header 32 bit → panjang pesan terenkripsi
    3. Mengambil ciphertext sesuai panjang
    4. Mendekripsi kembali dengan Vigenere manual
    """

    im = Image.open(image_path)
    im = im.convert("RGB")
    width, height = im.size

    pixels = list(im.getdata())
    bits = []

    # Ambil semua LSB dari RGB
    for r, g, b in pixels:
        bits.append(r & 1)
        bits.append(g & 1)
        bits.append(b & 1)

    # Ambil 32 bit pertama untuk panjang data
    header_bits = bits[:32]
    panjang_cipher = 0
    for bit in header_bits:
        panjang_cipher = (panjang_cipher << 1) | bit

    # Ambil ciphertext sesuai panjang
    data_bits = bits[32:32 + panjang_cipher * 8]
    cipher_bytes = _bytes_from_bits(data_bits)

    # Dekripsi manual
    key_bytes = key.encode("utf-8")
    plain_bytes = vigenere_decrypt_manual(cipher_bytes, key_bytes)
    return plain_bytes.decode("utf-8")

# ---------------------------------------------------------------------
# Fungsi CLI (command line interface)
# ---------------------------------------------------------------------
def _print_usage():
    print("=== Program Vigenere Cipher + LSB Steganografi ===")
    print("Penggunaan:")
    print("  python steg_vigenere.py embed <input_gambar> <output_gambar> <pesan> [--key kunci]")
    print("  python steg_vigenere.py extract <gambar_stego> [--key kunci]")
    print("\nContoh:")
    print("  python steg_vigenere.py embed cover.bmp hasil.bmp 'Halo Dunia' --key mochi")
    print("  python steg_vigenere.py extract hasil.bmp --key mochi")

def main():
    if len(sys.argv) < 2:
        _print_usage()
        return

    mode = sys.argv[1].lower()
    if mode == "embed":
        if len(sys.argv) < 5:
            _print_usage()
            return
        in_img = sys.argv[2]
        out_img = sys.argv[3]
        pesan = sys.argv[4]
        key = "mochi"
        if "--key" in sys.argv:
            key_index = sys.argv.index("--key")
            if key_index + 1 < len(sys.argv):
                key = sys.argv[key_index + 1]
        embed_message(in_img, out_img, pesan, key)

    elif mode == "extract":
        if len(sys.argv) < 3:
            _print_usage()
            return
        in_img = sys.argv[2]
        key = "mochi"
        if "--key" in sys.argv:
            key_index = sys.argv.index("--key")
            if key_index + 1 < len(sys.argv):
                key = sys.argv[key_index + 1]
        pesan = extract_message(in_img, key)
        print("=== Pesan hasil ekstraksi & dekripsi ===")
        print(pesan)

    else:
        _print_usage()

# ---------------------------------------------------------------------
# Jalankan program utama
# ---------------------------------------------------------------------
if __name__ == "__main__":
    main()
