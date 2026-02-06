#include <sodium.h>
#include <iostream>
#include <iomanip>
#include <vector>

void print_hex(const unsigned char* data, size_t len, const std::string& label) {
    std::cout << label << ": ";
    for (size_t i = 0; i < len; ++i) {
        std::cout << std::hex << std::setw(2) << std::setfill('0')
                  << static_cast<int>(data[i]);
    }
    std::cout << std::dec << std::endl;
}

int main() {
    if (sodium_init() < 0) {
        std::cerr << "Failed to initialize libsodium\n";
        return 1;
    }

    // Generate key pair
    unsigned char pk[crypto_box_PUBLICKEYBYTES];
    unsigned char sk[crypto_box_SECRETKEYBYTES];
    crypto_box_keypair(pk, sk);

    std::cout << "Generated Curve25519 Key Pair:\n\n";
    print_hex(pk, crypto_box_PUBLICKEYBYTES, "Public Key");
    print_hex(sk, crypto_box_SECRETKEYBYTES, "Private Key");

    std::cout << "\nNote: Store your private key securely!\n";

    return 0;
}
