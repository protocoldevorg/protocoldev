// Builds the fixture of the trace of the protocol of the attribute with the
// server of the attributes of BTstack.
//
// BTstack (BSD-3-Clause) implements the server of the protocol of the
// attribute. The program fills a database of the services and the
// characteristics, sends the requests of a client that discovers the
// peripheral, and writes the answers of the server.
//
// Build the program in the checkout of BTstack:
//
//   cc -o /tmp/gen_gatt gen_gatt.c \
//      src/ble/att_db.c src/ble/att_db_util.c src/ble/att_server.c \
//      src/ble/att_dispatch.c src/ble/att_client.c src/btstack_linked_list.c \
//      src/btstack_memory.c src/btstack_memory_pool.c src/btstack_tlv.c \
//      src/btstack_util.c src/btstack_crypto.c src/ble/le_device_db_memory.c \
//      src/ble/gatt_server.c src/ble/gatt_service_server.c \
//      src/hci_cmd.c src/hci_dump.c src/ble/ad_parser.c \
//      test/mock/mock.c test/mock/mock_btstack_tlv.c \
//      -I src -I src/ble -I platform/posix -I test/mock -I 3rd-party/rijndael
//
// The program writes the trace as JSON on the standard output.

#include <stdio.h>
#include <string.h>

#include "ble/att_db.h"
#include "ble/att_db_util.h"
#include "ble/att_server.h"
#include "bluetooth.h"

static void print_hex(const char * label, const uint8_t * data, uint16_t len) {
    printf("%s: \"", label);
    for (uint16_t index = 0; index < len; index++) printf("%02x", data[index]);
    printf("\"\n");
}

static void handle_request(att_connection_t * connection, const char * label, const uint8_t * request, uint16_t request_len) {
    uint8_t response[512];
    print_hex(label, request, request_len);
    uint16_t response_len = att_handle_request(connection, (uint8_t *) request, request_len, response);
    if (response_len) print_hex("response", response, response_len);
    printf("\n");
}

int main(void) {
    att_db_util_init();
    att_db_util_set_next_handle(1);

    // The Generic Access service with the name of the device and its appearance.
    att_db_util_add_service_uuid16(0x1800);
    att_db_util_add_characteristic_uuid16(0x2a00, ATT_PROPERTY_READ, ATT_SECURITY_NONE, ATT_SECURITY_NONE, NULL, 0);
    att_db_util_add_characteristic_uuid16(0x2a01, ATT_PROPERTY_READ, ATT_SECURITY_NONE, ATT_SECURITY_NONE, NULL, 0);

    // The Heart Rate service with the measurement and the position of the sensor.
    att_db_util_add_service_uuid16(0x180d);
    att_db_util_add_characteristic_uuid16(0x2a37, ATT_PROPERTY_NOTIFY, ATT_SECURITY_NONE, ATT_SECURITY_NONE, NULL, 0);
    att_db_util_add_characteristic_uuid16(0x2a38, ATT_PROPERTY_READ, ATT_SECURITY_NONE, ATT_SECURITY_NONE, NULL, 0);

    // The Battery service with the level of the battery.
    att_db_util_add_service_uuid16(0x180f);
    att_db_util_add_characteristic_uuid16(0x2a19, ATT_PROPERTY_READ | ATT_PROPERTY_NOTIFY, ATT_SECURITY_NONE, ATT_SECURITY_NONE, NULL, 0);

    att_connection_t connection;
    memset(&connection, 0, sizeof(connection));
    connection.mtu = 23;
    connection.max_mtu = 23;
    connection.encryption_key_size = 0;
    connection.authenticated = 0;
    connection.authorized = 0;

    printf("{\n");
    printf("\"source\": \"BTstack\",\n");
    printf("\"database\": {\n");
    printf("  \"services\": [\"0x1800\", \"0x180d\", \"0x180f\"],\n");
    printf("  \"characteristics\": [\"0x2a00\", \"0x2a01\", \"0x2a37\", \"0x2a38\", \"0x2a19\"]\n");
    printf("},\n");
    printf("\"trace\": [\n");

    // The exchange of the MTU with a client that asks for 185 bytes.
    uint8_t exchange_mtu[] = { ATT_EXCHANGE_MTU_REQUEST, 0xb9, 0x00 };
    handle_request(&connection, "request", exchange_mtu, sizeof(exchange_mtu));

    // The discovery of the services.
    uint8_t read_by_group[] = { ATT_READ_BY_GROUP_TYPE_REQUEST, 0x01, 0x00, 0xff, 0xff, 0x00, 0x28 };
    handle_request(&connection, "request", read_by_group, sizeof(read_by_group));

    // The discovery of the characteristics of the first service.
    uint8_t read_by_type[] = { ATT_READ_BY_TYPE_REQUEST, 0x01, 0x00, 0x04, 0x00, 0x03, 0x28 };
    handle_request(&connection, "request", read_by_type, sizeof(read_by_type));

    // The read of the position of the sensor.
    uint8_t read_request[] = { ATT_READ_REQUEST, 0x0b, 0x00 };
    handle_request(&connection, "request", read_request, sizeof(read_request));

    // The read of a handle that the peripheral does not hold.
    uint8_t invalid_read[] = { ATT_READ_REQUEST, 0xff, 0x00 };
    handle_request(&connection, "request", invalid_read, sizeof(invalid_read));

    printf("]\n}\n");
    return 0;
}

/* The stubs of the parts of the stack that the server of the attributes does
 * not use in the requests of the fixture. */
#include "hci.h"
#include "l2cap.h"
#include "ble/le_device_db.h"

bool hci_can_send_acl_le_packet_now(void) { return true; }

void l2cap_register_fixed_channel(btstack_packet_handler_t packet_handler, uint16_t channel_id) {
    (void) packet_handler;
    (void) channel_id;
}

void le_device_db_remote_csrk_get(int index, sm_key_t csrk) {
    (void) index;
    memset(csrk, 0, sizeof(sm_key_t));
}

uint32_t le_device_db_remote_counter_get(int index) {
    (void) index;
    return 0;
}

void le_device_db_remote_counter_set(int index, uint32_t counter) {
    (void) index;
    (void) counter;
}
