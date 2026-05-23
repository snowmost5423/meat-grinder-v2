ciphertext = input("Enter ciphertext: ")
password = input("Enter password: ")

min_iterations = 50
iterations = 0
processed_password = password
pad_sequence = ["E", "T", "?"]
original_ciphertext = ciphertext

alpha_dict = {
    "A" : "00",
    "B" : "01",
    "C" : "02",
    "D" : "03",
    "E" : "04",
    "F" : "05",
    "G" : "06",
    "H" : "07",
    "I" : "08",
    "J" : "09",
    "K" : "10",
    "L" : "11",
    "M" : "12",
    "N" : "13",
    "O" : "14",
    "P" : "15",
    "Q" : "16",
    "R" : "17",
    "S" : "18",
    "T" : "19",
    "U" : "20",
    "V" : "21",
    "W" : "22",
    "X" : "23",
    "Y" : "24",
    "Z" : "25",
    "." : "26",
    "?" : "27",
    " " : "28",
    "-" : "29",
    "," : "30",
    "1" : "31",
    "2" : "32",
    "3" : "33",
    "4" : "34",
    "5" : "35",
    "6" : "36",
    "7" : "37",
    "8" : "38",
    "9" : "39",
    "0" : "40",
    "+" : "41",
    "\"" : "42",
    "/" : "43",
    "*" : "44",
    "(" : "45",
    ")" : "46",
    "^" : "47",
    "!" : "48",
    "%" : "49",
    "=" : "50",
    "a" : "51",
    "b" : "52",
    "c" : "53",
    "d" : "54",
    "e" : "55",
    "f" : "56",
    "g" : "57",
    "h" : "58",
    "i" : "59",
    "j" : "60",
    "k" : "61",
    "l" : "62",
    "m" : "63",
    "n" : "64",
    "o" : "65",
    "p" : "66",
    "q" : "67",
    "r" : "68",
    "s" : "69",
    "t" : "70",
    "u" : "71",
    "v" : "72",
    "w" : "73",
    "x" : "74",
    "y" : "75",
    "z" : "76",
    "\'" : "77",
    "@" : "78"
}

deci_dict = {value : key for key, value in alpha_dict.items()}

base_val = len(alpha_dict)

def convert_alpha_decimal(alpha : str):
    decimal = ""
    for i in list(alpha):
        decimal += " " + alpha_dict[i]
    return decimal

def shift_decimal(decimal : str, key :str):
    shifted = ""
    shift = 0
    for i in key:
        shift += int(alpha_dict[i])
    for i in decimal.split():
        i = int(i)
        i = str((i + shift) % base_val)
        if len(i) < 2:
            i = "0" + i
        shifted += " " + i
    return shifted

def unshift_decimal(decimal : str, key : str):
    shifted = ""
    shift = 0
    for i in key:
        shift += int(alpha_dict[i])
    for i in decimal.split():
        i = int(i)
        i = str((i - shift) % base_val)
        if len(i) < 2:
            i = "0" + i
        shifted += " " + i
    return shifted

def convert_decimal_binary(decimal : str):
    binary = ""
    for i in decimal.split():
        integer = int(i)
        temp = ""
        while integer > 0:
            temp = str(integer % 2) + temp
            integer //= 2
        while len(temp) < 8:
            temp = "0" + temp
        binary += " " + temp
    return binary

def convert_decimal_alpha(decimal : str):
    alpha = ""
    for i in decimal.split():
        alpha += deci_dict[i]
    return alpha

def convert_binary_hex(binary : str):
    hex = ""
    for i in binary.split():
        bin1 = i[: 4]
        bin2 = i[4 :]
        bins = [bin1, bin2]
        temp = ""
        for j in bins:
            total = 0
            for k in range(-1, -5, -1):
                total += int(j[k])*(2**((k * -1) - 1))
            total = str(total)
            while len(total) < 2:
                total = "0" + total
            temp += deci_dict[total]
        hex += temp
    return hex

def shift_hex_alpha(hex : str):
    alpha = ""
    offset = int(alpha_dict[hex[0]]) + 21
    multiplier = (101 + int(alpha_dict[hex[len(hex) // 2]])) + 1
    prev_val = 1
    if multiplier % base_val == 0:
        multiplier += 1
    for i in hex:
        int_val = int(alpha_dict[i])
        scrambled_index = str(((int_val * multiplier) + offset) % base_val)
        if len(scrambled_index) < 2:
            scrambled_index = "0" + scrambled_index
        alpha += deci_dict[scrambled_index]
        multiplier += 3 * prev_val
        prev_val = int_val
    return alpha

def subtract_ciphertext_password(password : str, ciphertext : str):
    message = ""
    pswrd = password
    cphr = ciphertext
    for i in range(len(cphr)):
        sum_val = str((int(alpha_dict[cphr[i]]) - int(alpha_dict[pswrd[i]])) % base_val)
        while len(sum_val) < 2:
            sum_val = "0" + sum_val
        message += deci_dict[sum_val]
    return message

salt = ciphertext[: 16]
for _ in range(min_iterations):
    s_decimal = convert_alpha_decimal(salt)
    shifted_s_decimal = unshift_decimal(s_decimal, processed_password)
    s_shifted_alpha = convert_decimal_alpha(shifted_s_decimal)
    salt = s_shifted_alpha
processed_password += salt
ciphertext = ciphertext[16 :]

for i in range(int(alpha_dict[processed_password[-1]])):
    processed_password += pad_sequence[i % 3]

while len(processed_password) < 16:
    total = 0
    for i in processed_password:
        total += int(alpha_dict[i])
    total %= base_val
    total = str(total)
    while len(total) < 2:
        total = "0" + total
    processed_password += deci_dict[total]

while len(processed_password) < len(ciphertext) or iterations < min_iterations:
    decimal = convert_alpha_decimal(processed_password)
    shifted_decimal = shift_decimal(decimal, processed_password)
    binary = convert_decimal_binary(shifted_decimal)
    hex = convert_binary_hex(binary)
    shifted_alpha = shift_hex_alpha(hex)
    if len(shifted_alpha) > len(ciphertext) + 1000:
        shifted_alpha = shifted_alpha[: max(len(ciphertext) + 1000, 2000)]
    processed_password = shifted_alpha
    iterations += 1

total = 0

for i in processed_password:
    total += int(alpha_dict[i])

total += len(processed_password)

processed_password = processed_password[: len(ciphertext)]

unshifted_ciphertext = ""

for j in ciphertext:
    shift_int_val = (int(alpha_dict[j]) - total) % base_val
    shift_int_val = str(shift_int_val)
    while len(shift_int_val) < 2:
        shift_int_val = "0" + shift_int_val
    unshifted_ciphertext += deci_dict[shift_int_val]

message = subtract_ciphertext_password(processed_password, unshifted_ciphertext)

print(f"{original_ciphertext} \n decrypted with: {password} \n result: \n{message}")