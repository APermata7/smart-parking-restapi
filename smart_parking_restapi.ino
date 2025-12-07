#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include <ESP32Servo.h>
#include "AsconESP.h"

// ================= PIN =================
const int PIN_IR1   = 5;
const int PIN_IR2   = 18;
const int PIN_SERVO = 12;

// ================= WIFI =================
const char* WIFI_SSID = "SSID_WIFI";
const char* WIFI_PASS = "PASS_WIFI";

// ================= SERVER =================
String serverURL = "http://YOUR_IP_ADDRESS:5000/api/parking";

// ================= SERVO =================
Servo gateServo;
const int POS_TUTUP = 0;
const int POS_BUKA  = 90;

// ================= TIMING =================
unsigned long lastDetection = 0;
const unsigned long detectionDelay = 3000;
const unsigned long maxOpenDuration = 5000;

uint64_t nonceCounter = 0;

// Edge detection flags
int prevIr1 = HIGH;
int prevIr2 = HIGH;

bool gateOpen = false;
unsigned long gateOpenedAt = 0;

bool entranceDetected = false;
bool exitDetected = false;

// ======================================================
void setup() {
    Serial.begin(115200);

    pinMode(PIN_IR1, INPUT);
    pinMode(PIN_IR2, INPUT);

    gateServo.attach(PIN_SERVO);
    gateServo.write(POS_TUTUP);

    connectWiFi();
}

// ======================================================
void loop() {
    unsigned long now = millis();
    int ir1 = digitalRead(PIN_IR1);
    int ir2 = digitalRead(PIN_IR2);

    // ===== DETEKSI MASUK / KELUAR =====
    if (prevIr1 == HIGH && ir1 == LOW && now - lastDetection > detectionDelay) {
        Serial.println("Mobil masuk");
        entranceDetected = true;
        openGate();
        lastDetection = now;
    }

    if (prevIr2 == HIGH && ir2 == LOW && now - lastDetection > detectionDelay) {
        Serial.println("Mobil keluar");
        exitDetected = true;
        openGate();
        lastDetection = now;
    }

    // ===== AUTO CLOSE =====
    if (gateOpen) {
        unsigned long openDuration = now - gateOpenedAt;

        if (openDuration >= maxOpenDuration) {
            Serial.println("Gate auto-close timeout");
            closeGate();
            entranceDetected = exitDetected = false;
        } else {
            if (entranceDetected && ir2 == HIGH) {
                sendEncryptedPayload("entrance");
                if (openDuration >= 5000) {
                    closeGate();
                    entranceDetected = false;
                }
            }

            if (exitDetected && ir1 == HIGH) {
                sendEncryptedPayload("exit");
                if (openDuration >= 5000) {
                    closeGate();
                    exitDetected = false;
                }
            }
        }
    }

    prevIr1 = ir1;
    prevIr2 = ir2;
}

// ======================================================
// WIFI
// ======================================================
void connectWiFi() {
    Serial.print("Connecting to WiFi...");
    WiFi.begin(WIFI_SSID, WIFI_PASS);

    unsigned long start = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start < 15000) {
        delay(500);
        Serial.print(".");
    }

    if (WiFi.status() == WL_CONNECTED) {
        Serial.println("\nWiFi connected!");
        Serial.print("IP: ");
        Serial.println(WiFi.localIP());
    } else {
        Serial.println("\nWiFi failed or timeout.");
    }
}

// ======================================================
// GATE CONTROL
// ======================================================
void openGate() {
    gateServo.write(POS_BUKA);
    gateOpen = true;
    gateOpenedAt = millis();
}

void closeGate() {
    gateServo.write(POS_TUTUP);
    gateOpen = false;
}

// ======================================================
// ENKRIPSI + SEND
// ======================================================
void sendEncryptedPayload(const char* status) {
    DynamicJsonDocument doc(256);
    doc["status"] = status;
    doc["timestamp"] = millis();

    char plaintext[256];
    serializeJson(doc, plaintext);

    size_t plen = strlen(plaintext);

    // ------------ NONCE (MAC + COUNTER) ------------
    uint8_t nonce[16] = {0};
    uint8_t mac[6];
    WiFi.macAddress(mac);

    for (int i = 0; i < 6; i++) nonce[i] = mac[i];

    nonceCounter++;
    for (int i = 0; i < 8; i++)
        nonce[15 - i] = (nonceCounter >> (8 * i)) & 0xFF;

    // ------------ KEY ------------
    uint8_t key[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F
    };

    uint8_t ciphertext[256];
    int cipherLen = ascon_encrypt_arduino(key, nonce, NULL, 0,
                                          (uint8_t*)plaintext, plen, ciphertext);

    String cipherHex = bytesToHex(ciphertext, cipherLen);
    String nonceHex  = bytesToHex(nonce, 16);

    if (WiFi.status() == WL_CONNECTED) {
        HTTPClient http;
        http.begin(serverURL);

        http.addHeader("Content-Type", "application/json");

        DynamicJsonDocument body(256);
        String macStr = WiFi.macAddress();
        macStr.toUpperCase();

        body["mac"] = macStr;
        body["ciphertext_hex"] = cipherHex;
        body["nonce_hex"] = nonceHex;
        body["ad_hex"] = "";

        String json;
        serializeJson(body, json);

        int code = http.POST(json);
        String resp = http.getString();

        Serial.print("HTTP POST: ");
        Serial.println(code);
        Serial.println(resp);

        http.end();

        processServerCommand(resp);
    } else {
        Serial.println("WiFi not connected, payload NOT sent");
    }
}

// ======================================================
void processServerCommand(String resp) {
    if (resp.length() == 0) return;

    DynamicJsonDocument doc(128);
    if (deserializeJson(doc, resp)) return;

    const char* cmd = doc["cmd"];
    if (!cmd) return;

    if (strcmp(cmd, "open_gate") == 0) openGate();
    if (strcmp(cmd, "close_gate") == 0) closeGate();
}

// ======================================================
String bytesToHex(const uint8_t* data, size_t len) {
    String s = "";
    char buf[3];

    for (size_t i = 0; i < len; i++) {
        sprintf(buf, "%02X", data[i]);
        s += buf;
    }

    return s;
}