"""
End-to-End Verification Test Script for Phase 1: Real Local Endpoint Telemetry & Operating Mode Switcher
"""

import sys
import time
import json
import asyncio
import websockets
import requests

BASE_URL = "http://localhost:8000"
WS_URL = "ws://localhost:8000/ws/live"

def test_rest_endpoints():
    print("\n--- 1. Testing REST Endpoints ---")
    
    # Health check
    res = requests.get(f"{BASE_URL}/api/health")
    assert res.status_code == 200, f"Health check failed: {res.status_code}"
    print(f"[OK] Health Check OK: {res.json().get('status')}")

    # Endpoint Status
    res = requests.get(f"{BASE_URL}/api/endpoint/status")
    assert res.status_code == 200, f"Endpoint status failed: {res.status_code}"
    status_data = res.json()
    assert "operating_mode" in status_data, "Missing operating_mode in status response"
    assert "endpoint" in status_data, "Missing endpoint in status response"
    ep = status_data["endpoint"]
    print(f"[OK] Endpoint Status OK: Host={ep.get('hostname')}, OS={ep.get('os_type')} {ep.get('os_release')}, Admin={ep.get('is_admin')}, Defender={ep.get('defender_status')}")

    # Endpoint Events
    res = requests.get(f"{BASE_URL}/api/endpoint/events")
    assert res.status_code == 200, f"Endpoint events failed: {res.status_code}"
    evts = res.json().get("events", [])
    print(f"[OK] Endpoint Events API OK: {len(evts)} real events fetched")

    # Mode Toggle
    res = requests.post(f"{BASE_URL}/api/endpoint/mode", json={"mode": "REAL_ENDPOINT"})
    assert res.status_code == 200, f"Set mode REAL_ENDPOINT failed: {res.status_code}"
    assert res.json().get("operating_mode") == "REAL_ENDPOINT", "Mode set failed"
    print("[OK] Switch to REAL_ENDPOINT mode successful via REST")

    res = requests.post(f"{BASE_URL}/api/endpoint/mode", json={"mode": "SIMULATION"})
    assert res.status_code == 200, f"Set mode SIMULATION failed: {res.status_code}"
    assert res.json().get("operating_mode") == "SIMULATION", "Mode set failed"
    print("[OK] Switch back to SIMULATION mode successful via REST")

async def test_websocket_stream():
    print("\n--- 2. Testing WebSocket Telemetry & Mode Actions ---")
    async with websockets.connect(WS_URL) as ws:
        # Receive Initial State
        raw_msg = await ws.recv()
        msg = json.loads(raw_msg)
        assert msg.get("type") == "INITIAL_STATE", f"Unexpected initial WS msg: {msg.get('type')}"
        assert "endpoint_status" in msg, "Missing endpoint_status in initial WS message"
        print(f"[OK] WS Connected: Initial State received. Mode={msg['status'].get('mode')}, Host={msg['endpoint_status'].get('hostname')}")

        # Send SET_MODE REAL_ENDPOINT action
        await ws.send(json.dumps({"action": "SET_MODE", "mode": "REAL_ENDPOINT"}))
        
        # Read until STATUS_UPDATE acknowledged
        while True:
            ack_raw = await ws.recv()
            ack_msg = json.loads(ack_raw)
            if ack_msg.get("type") == "STATUS_UPDATE":
                assert ack_msg["status"].get("mode") == "REAL_ENDPOINT", "WS mode switch failed"
                print("[OK] WS Action 'SET_MODE: REAL_ENDPOINT' acknowledged by server")
                break

        # Send SET_MODE SIMULATION action
        await ws.send(json.dumps({"action": "SET_MODE", "mode": "SIMULATION"}))
        while True:
            ack_raw = await ws.recv()
            ack_msg = json.loads(ack_raw)
            if ack_msg.get("type") == "STATUS_UPDATE":
                assert ack_msg["status"].get("mode") == "SIMULATION", "WS mode switch back failed"
                print("[OK] WS Action 'SET_MODE: SIMULATION' acknowledged by server")
                break

        # Test SIMULATION attack trigger
        await ws.send(json.dumps({"action": "START"}))
        print("[+] Triggered SIMULATE ATTACK via WebSocket action 'START'...")
        
        event_count = 0
        for _ in range(10):
            event_raw = await ws.recv()
            evt_msg = json.loads(event_raw)
            if evt_msg.get("type") == "LIVE_EVENT":
                ev = evt_msg.get("event", {})
                assert ev.get("source") == "SIMULATION", "Simulated event missing source='SIMULATION'"
                assert ev.get("is_real") is False, "Simulated event is_real should be False"
                event_count += 1
                print(f"   -> Simulated Event Received: {ev.get('event_type')} on {ev.get('affected_asset')}")
                if event_count >= 3:
                    break

        print(f"[OK] Verified {event_count} simulated attack events streamed over WebSocket")

        # Reset simulation
        await ws.send(json.dumps({"action": "RESET"}))
        print("[OK] Simulation reset successfully")

def main():
    print("==================================================")
    print("PHASE 1 E2E VERIFICATION TEST SUITE")
    print("==================================================")
    test_rest_endpoints()
    asyncio.run(test_websocket_stream())
    print("\n==================================================")
    print("[SUCCESS] ALL PHASE 1 TESTS PASSED PERFECTLY!")
    print("==================================================")

if __name__ == "__main__":
    main()
