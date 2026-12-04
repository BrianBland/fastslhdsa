import Spec
import SpecExt

/-!
The executable specification behind the line protocol of tools/ref/driver.c,
so the deterministic simulation (dst/) can use FIPS 205 itself as its
differential reference:

  dst --seed N --ref formal/.lake/build/bin/oracle --require-ref

One request per line on stdin, one response per line on stdout; byte
strings are hex, "-" is empty.

  keygen ALG SK_SEED SK_PRF PK_SEED   -> ok SK PK
  sign   ALG MODE SK MSG CTX RND      -> ok SIG | err REASON
  verify ALG MODE PK MSG CTX SIG      -> ok 1 | ok 0 | err REASON
  sizes  ALG                          -> ok N PK_BYTES SK_BYTES SIG_BYTES

MODE is internal (CTX must be "-"), pure, or hash:PH with PH an ACVP hash
name. RND "-" selects deterministic signing (opt_rand = PK.seed).
-/

open Spec

def field (s : String) : Option Bytes := if s == "-" then some [] else Hex.decode? s

def hexField (b : Bytes) : String := if b.isEmpty then "-" else Hex.encode b

inductive Mode where
  | internal | pure | hash (ph : PreHash)

def parseMode (s : String) : Option Mode :=
  if s == "internal" then some .internal
  else if s == "pure" then some .pure
  else if s.startsWith "hash:" then (PreHash.ofAcvpName? (s.drop 5).toString).map .hash
  else none

def keygen (p : Params) (f : List Bytes) : String :=
  match f with
  | [skSeed, skPrf, pkSeed] =>
    if skSeed.length != p.n || skPrf.length != p.n || pkSeed.length != p.n then "err seed_length"
    else
      let (sk, pk) := slhKeygenInternal p skSeed skPrf pkSeed
      s!"ok {hexField sk} {hexField pk}"
  | _ => "err field_count"

def sign (p : Params) (mode : Mode) (f : List Bytes) : String :=
  match f with
  | [sk, msg, ctx, rnd] =>
    if sk.length != 4 * p.n then "err sk_length"
    else if !rnd.isEmpty && rnd.length != p.n then "err rnd_length"
    else
      let rnd := if rnd.isEmpty then block p sk 2 else rnd
      let sig := match mode with
        | .internal => if ctx.isEmpty then some (slhSignInternal p msg sk rnd) else none
        | .pure => slhSign p msg ctx sk rnd
        | .hash ph => hashSlhSign p msg ctx ph sk rnd
      match sig with
      | some s => s!"ok {hexField s}"
      | none => if ctx.length > 255 then "err ctx_length" else "err sign_failed"
  | _ => "err field_count"

def verify (p : Params) (mode : Mode) (f : List Bytes) : String :=
  match f with
  | [pk, msg, ctx, sig] =>
    if pk.length != 2 * p.n then "err pk_length"
    else
      match mode with
      | .internal => if ctx.isEmpty then s!"ok {if slhVerifyInternal p msg sig pk then 1 else 0}"
                     else "err ctx_in_internal"
      | .pure => s!"ok {if slhVerify p msg sig ctx pk then 1 else 0}"
      | .hash ph => s!"ok {if hashSlhVerify p msg sig ctx ph pk then 1 else 0}"
  | _ => "err field_count"

def respond (line : String) : String :=
  let tokens := (line.splitOn " ").filter (· != "") |>.map (·.trimAscii.toString) |>.filter (· != "")
  match tokens with
  | [] => "err field_count"
  | [cmd] => if cmd == "sizes" || cmd == "keygen" || cmd == "sign" || cmd == "verify" then "err field_count" else "err command"
  | cmd :: alg :: rest =>
    match parameterSets.lookup alg with
    | none => "err parameter_set"
    | some p =>
      if cmd == "sizes" && rest.isEmpty then
        s!"ok {p.n} {2 * p.n} {4 * p.n} {p.sigBytes}"
      else if cmd == "keygen" && rest.length == 3 then
        match rest.mapM field with
        | some f => keygen p f
        | none => "err hex"
      else if (cmd == "sign" || cmd == "verify") && rest.length == 5 then
        match rest.tail.mapM field with
        | none => "err hex"
        | some f =>
          match parseMode rest.head! with
          | none => if cmd == "sign" then "err sign_failed" else "err mode"
          | some mode => if cmd == "sign" then sign p mode f else verify p mode f
      else "err command"

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let line := line.trimAscii.toString
  unless line.isEmpty do
    stdout.putStrLn (respond line)
    stdout.flush
  loop stdin stdout

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
