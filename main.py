import bcrypt
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Bcrypt Hashing API")

class HashRequest(BaseModel):
  password: str

class VerifyRequest(BaseModel):
  plain_password: str
  hashed_password: str


def hash_password(password: str) -> str:
  salt = bcrypt.gensalt()
  hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
  return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
  try:
    return bcrypt.checkpw(
        plain_password.encode("utf-8"), hashed_password.encode("utf-8")
    )
  except Exception:
    return False


@app.post("/hash", summary="Băm mật khẩu")
def api_hash_password(payload: HashRequest):
  if not payload.password:
    raise HTTPException(status_code=400, detail="Mật khẩu không được để trống")

  hashed = hash_password(payload.password)
  return {"hashed_password": hashed}


@app.post("/verify", summary="Kiểm tra mật khẩu")
def api_verify_password(payload: VerifyRequest):
  is_match = verify_password(payload.plain_password, payload.hashed_password)
  return {
      "is_valid": is_match,
      "message": "Mật khẩu hợp lệ" if is_match else "Mật khẩu không chính xác",
  }