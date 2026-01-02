package bankcard;

import javacard.framework.Applet;
import javacard.framework.APDU;
import javacard.framework.ISOException;
import javacard.framework.ISO7816;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.Signature;
import javacard.security.KeyPair;
import javacard.security.RSAPrivateKey;
import javacard.security.RSAPublicKey;
import javacard.security.KeyBuilder;
import javacard.security.RandomData;
import javacardx.apdu.ExtendedLength;
import javacard.security.CryptoException;

public class CitizenCard extends Applet implements ExtendedLength {

	private static final byte[] PIN_DEFAULT = new byte[] { (byte) '1', (byte) '2', (byte) '3', (byte) '4', (byte) '5',
			(byte) '6' };
	private static final byte PIN_RETRY = 5;
	private final AESKey userDerivedKey;
	private final AESKey masterDerivedKey;
	private final AESKey key;
	private final AesConfig aes;

	private boolean isValidated;
	private byte retry;
	private byte tryRemaining;

	// Extended APDU CDATA Length
	private short dataLen;

	// Common Card Info
	private final byte[] cardId;
	private final byte[] userPin;
	private final byte[] masterPin;
	private byte[] createDate;
	private byte[] expirationDate;
	private byte[] wrappedUserAesKey;
	private byte[] wrappedMasterAesKey;

	// INS
	private static final byte INS_VERIFY = (byte) 0x00;
	private static final byte INS_CREATE = (byte) 0x01;
	private static final byte INS_GET = (byte) 0x02;
	private static final byte INS_UPDATE = (byte) 0x03;
	private static final byte INS_RESET_TRY_PIN = (byte) 0x10;

	// P1
	private static final byte PIN = (byte) 0x04;
	private static final byte CITIZEN_INFORMATION = (byte) 0x05;
	private static final byte SIGNATURE = (byte) 0x06;
	private static final byte FORGET_PIN = (byte) 0x0A;
	private static final byte ACTIVE_CARD = (byte) 0x0B;
	private static final byte INACTIVE_CARD = (byte) 0x0C;

	// P2
	private static final byte INFORMATION = (byte) 0x07;
	private static final byte CARD_ID = (byte) 0x0A;
	private static final byte AVATAR = (byte) 0x09;
	private static final byte TRY_REMAINING = (byte) 0x08;

	// Handle Personal Information
	private byte[] personalInformation;
	private short informationDataLength = 0;

	// Handle Avatar Image
	private short IMAGE_MAX_SIZE = (short) 15360;
	private byte[] avatar;
	private byte[] avatarBuffer;
	private short sizeAvatar = 0;

	// Signature
	private final Signature signature;
	private final byte[] signatureBuf;
	private RSAPrivateKey privateKey;
	private RSAPublicKey publicKey;

	// PBKDF2
	private PBKDF2Util pbkdf2;
	private byte[] pinSalt; // lu salt (persistent EEPROM)
	private byte[] masterPinSalt;
	private static final short SALT_LEN = (short) 16; // 16 bytes salt
	private static final short PBKDF2_ITERATIONS = (short) 10; // dieu chinh tuy the
	private static final short PIN_DERIVED_LEN = (short) 16; // 16 bytes 

	public CitizenCard() {
		aes = new AesConfig();
		userPin = new byte[16];
		masterPin = new byte[16];
		cardId = new byte[12];
		createDate = new byte[10];
		wrappedUserAesKey = new byte[16];
		wrappedMasterAesKey = new byte[16];
		retry = PIN_RETRY;
		tryRemaining = PIN_RETRY;
		isValidated = false;
		
		pbkdf2 = new PBKDF2Util();
		pinSalt = new byte[SALT_LEN];
		masterPinSalt = new byte[SALT_LEN];
		RandomData rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
		rng.generateData(pinSalt, (short)0, SALT_LEN);

		byte[] derived = JCSystem.makeTransientByteArray(PIN_DERIVED_LEN, JCSystem.CLEAR_ON_RESET);
		pbkdf2.deriveKey(
			PIN_DEFAULT, (short)0, (short)PIN_DEFAULT.length,
			pinSalt, (short)0, SALT_LEN,
			PBKDF2_ITERATIONS,
			derived, (short)0, PIN_DERIVED_LEN
		);
		Util.arrayCopyNonAtomic(derived, (short)0, userPin, (short)0, PIN_DERIVED_LEN);
		
		key = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, (short) 128, false);
		userDerivedKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, (short) 128, false);
		masterDerivedKey = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, (short) 128, false);
		
		avatarBuffer = new byte[IMAGE_MAX_SIZE];
		avatar = new byte[IMAGE_MAX_SIZE];
		personalInformation = new byte[1024];

		signature = Signature.getInstance(Signature.ALG_RSA_SHA_PKCS1, false);
		signatureBuf = JCSystem.makeTransientByteArray((short) (KeyBuilder.LENGTH_RSA_1024 / 8),
				JCSystem.CLEAR_ON_RESET);
	}

	public void process(APDU apdu) {
		if (selectingApplet()) {
			return;
		}

		byte[] buf = processAPDU(apdu);
		switch (buf[ISO7816.OFFSET_INS]) {
			case INS_VERIFY:
				verify(buf, apdu);
				break;
			case INS_CREATE:
				create(buf, apdu);
				break;
			case INS_GET:
				get(apdu);
				break;
			case INS_UPDATE:
				update(buf, apdu);
				break;
			default:
				ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
	}

	public byte[] processAPDU(APDU apdu) {
		short pointer = 7;
		short byteRead = 0;
		short totalDataLen = 0;
		byte[] buf = apdu.getBuffer();

		// Get Data length in bytes
		// If the second LC byte is not 0x00 => LC has data in 2 byte
		if (buf[ISO7816.OFFSET_LC + 1] != 0x00) {
			dataLen = UtilLC.getLong(buf, (short) (ISO7816.OFFSET_LC));

		} else {
			dataLen = UtilLC.getShort(buf, (short) (ISO7816.OFFSET_LC));
		}

		totalDataLen = dataLen;

		// Padding data bytes array into divisable with 16
		// This will support process avatar image
		short standardLen = (short) (totalDataLen + (16 - (totalDataLen % 16)));

		// Receive data
		byte[] buf_temp = new byte[(short) (standardLen + 8)];
		byteRead = (short) (apdu.setIncomingAndReceive());
		Util.arrayCopy(buf, ISO7816.OFFSET_CLA, buf_temp, (short) 0, (short) 7);
		Util.arrayCopy(buf, ISO7816.OFFSET_EXT_CDATA, buf_temp, pointer, byteRead);
		totalDataLen -= byteRead;
		pointer += byteRead;
		byteRead = apdu.receiveBytes((short) 0);

		while (totalDataLen > 0) {
			Util.arrayCopy(buf, (short) 0, buf_temp, pointer, byteRead);

			pointer += byteRead;
			totalDataLen -= byteRead;

			byteRead = apdu.receiveBytes((short) 0);
		}

		return buf_temp;
	}

	// 00 02 05 07
	private void get(APDU apdu) throws ISOException {
		byte[] buf = apdu.getBuffer();
		if (buf[ISO7816.OFFSET_P1] != CITIZEN_INFORMATION) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}

		switch (buf[ISO7816.OFFSET_P2]) {
			case INFORMATION:
				getInformation(apdu);
				break;
			case AVATAR:
				getAvatar(apdu);
				break;
			case CARD_ID:
				getCardId(apdu);
				break;
			case TRY_REMAINING:
				getTryRemaining(apdu);
				break;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}
	}

	private void update(byte[] buf, APDU apdu) throws ISOException {

		switch (buf[ISO7816.OFFSET_P1]) {
			case CITIZEN_INFORMATION:
				break;
			case PIN:
				updatePin(buf, apdu);
				return;
			case FORGET_PIN:
				forgetPin(buf, apdu);
				return;
			case ACTIVE_CARD:
				activeCard(apdu);
				return;
			case INACTIVE_CARD:
				inActiveCard(apdu);
				return;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}

		byte P2 = buf[ISO7816.OFFSET_P2];
		if (P2 == AVATAR) {
			updateAvatar(buf, apdu);
			return;
		}

		switch (P2) {
			case INFORMATION:
				updateInformation(buf, apdu);
				break;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}
	}

	private void activeCard(APDU apdu) {
		byte[] buf = apdu.getBuffer();
		tryRemaining = retry;
		buf[(short) 0] = tryRemaining;
		apdu.setOutgoingAndSend((short) 0, (short) 1);
	}

	private void inActiveCard(APDU apdu) {
		byte[] buf = apdu.getBuffer();
		tryRemaining = (short) 0;
		buf[(short) 0] = tryRemaining;
		apdu.setOutgoingAndSend((short) 0, (short) 1);
	}

	private void updateInformation(byte[] buf, APDU apdu) {
		byte[] apduBuf = apdu.getBuffer();
		if (dataLen == (byte) 0x00) {
			ISOException.throwIt(ISO7816.SW_DATA_INVALID);
		}
		short offset;
		short offsetPin;
		short length;

		JCSystem.beginTransaction();
		Util.arrayFillNonAtomic(personalInformation, (short) 0, informationDataLength, (byte) 0x00);
		length = dataLen;

		// personal information
		offset = (short) ISO7816.OFFSET_EXT_CDATA; // offset C Ext data
		informationDataLength = (short) (length);

		informationDataLength = aes.encode(buf, (short) (offset), (short) (length), key, personalInformation);
		normalizeData(personalInformation, (short) (informationDataLength + 1));

		JCSystem.commitTransaction();

		Util.arrayCopyNonAtomic(buf, (short) (offset), apduBuf, (short) 0, informationDataLength);
		apdu.setOutgoingAndSend((short) 0, informationDataLength);
	}

	private void forgetPin(byte[] buf, APDU apdu) throws ISOException {
		byte offsetCData = ISO7816.OFFSET_EXT_CDATA;
		short length = 6;
		
		if (matchMasterPin(buf, (byte) (offsetCData), length)) {
			offsetCData += (byte) (length) + (byte) 1;
			
			// get plain aes key
			byte[] plainAesKey = new byte[16];
			aes.decode(wrappedUserAesKey, 
						(short) 0, 
						(short) 16, 
						userDerivedKey, 
						plainAesKey,
						(short) 0);
						
			// Derive from new user pin
			RandomData rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
			rng.generateData(pinSalt, (short)0, SALT_LEN);
			byte[] derived = JCSystem.makeTransientByteArray(PIN_DERIVED_LEN, JCSystem.CLEAR_ON_RESET);
			pbkdf2.deriveKey(
				buf, (short) offsetCData, length,
				pinSalt, (short)0, SALT_LEN,
				PBKDF2_ITERATIONS,
				derived, (short)0, PIN_DERIVED_LEN
			);
			
			// Save user derived pin
			Util.arrayCopyNonAtomic(derived, (short)0, userPin, (short)0, PIN_DERIVED_LEN);
			
			// re-encode aes key
			userDerivedKey.setKey(derived, (short) 0);
			aes.encode(plainAesKey, (short) 0, (short) 16, userDerivedKey, wrappedUserAesKey);
			
			tryRemaining = retry;
			return;
		}
		buf[ISO7816.OFFSET_EXT_CDATA] = getTryRemaining();
		apdu.setOutgoingAndSend(ISO7816.OFFSET_EXT_CDATA, (short) 1);
		ISOException.throwIt(ISO7816.SW_WRONG_DATA);
	}

	private void updatePin(byte[] buf, APDU apdu) throws ISOException {
		byte offsetCData = ISO7816.OFFSET_EXT_CDATA;
		short length = 6;
		
		if (match(buf, (byte) (offsetCData), length)) {
			offsetCData += (byte) (length) + (byte) 1;
			
			// get plain aes key
			byte[] plainAesKey = new byte[16];
			aes.decode(wrappedUserAesKey, 
						(short) 0, 
						(short) 16, 
						userDerivedKey, 
						plainAesKey,
						(short) 0);
						
			// Derive from new user pin
			RandomData rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
			rng.generateData(pinSalt, (short)0, SALT_LEN);
			byte[] derived = JCSystem.makeTransientByteArray(PIN_DERIVED_LEN, JCSystem.CLEAR_ON_RESET);
			pbkdf2.deriveKey(
				buf, (short) offsetCData, length,
				pinSalt, (short)0, SALT_LEN,
				PBKDF2_ITERATIONS,
				derived, (short)0, PIN_DERIVED_LEN
			);
			
			// Save user derived pin
			Util.arrayCopyNonAtomic(derived, (short)0, userPin, (short)0, PIN_DERIVED_LEN);
			
			// re-encode aes key
			userDerivedKey.setKey(derived, (short) 0);
			aes.encode(plainAesKey, (short) 0, (short) 16, userDerivedKey, wrappedUserAesKey);
			
			tryRemaining = retry;
			return;
		}
		buf[ISO7816.OFFSET_EXT_CDATA] = getTryRemaining();
		apdu.setOutgoingAndSend(ISO7816.OFFSET_EXT_CDATA, (short) 1);
		ISOException.throwIt(ISO7816.SW_WRONG_DATA);
	}
	
	// kiem tra ma pin admin nhap vao va ma master pin hien tai
	// checkma pin(bam) va ma pin dang co (bam) trong the
	public boolean matchMasterPin(byte[] buf, byte offset, short length) {
		byte[] temp = JCSystem.makeTransientByteArray(PIN_DERIVED_LEN, JCSystem.CLEAR_ON_RESET);

		pbkdf2.deriveKey(
			buf, (short) offset, length,
			masterPinSalt, (short)0, SALT_LEN,
			PBKDF2_ITERATIONS,
			temp, (short)0, PIN_DERIVED_LEN
		);

		if (Util.arrayCompare(masterPin, (short)0, temp, (short)0, PIN_DERIVED_LEN) == (byte)0x00) {
			this.isValidated = true;
			return true;
		}
    
		return false;
	}
	
	// kiem tra ma pin nhap vao va ma pin hien tai
	// checkma pin(bam) va ma pin dang co (bam) trong the
	public boolean match(byte[] buf, byte offset, short length) {
		if (tryRemaining == (byte) 0x00) {
			return false;

		}
		
		byte[] temp = JCSystem.makeTransientByteArray(PIN_DERIVED_LEN, JCSystem.CLEAR_ON_RESET);

		short derivedLen = pbkdf2.deriveKey(
			buf, (short) offset, length,
			pinSalt, (short)0, SALT_LEN,
			PBKDF2_ITERATIONS,
			temp, (short)0, PIN_DERIVED_LEN
		);

		if (Util.arrayCompare(userPin, (short)0, temp, (short)0, PIN_DERIVED_LEN) == (byte)0x00) {
			this.tryRemaining = retry;
			this.isValidated = true;
			return true;
		}
    
		tryRemaining--;
		return false;
	}
	
	

	private void getCardId(APDU apdu) {
		if (cardId[0] == 0x00) {
			ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);
		}

		byte[] buffer = apdu.getBuffer();
		Util.arrayCopyNonAtomic(cardId, (short) 0, buffer, (short) 0, (short) 12);
		apdu.setOutgoingAndSend((short) 0, (short) 12);
	}

	private void getInformation(APDU apdu) {
		informationDataLength = getArrayLen(personalInformation);

		if (informationDataLength == 0)
			ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);

		byte[] buffer = apdu.getBuffer();
		
		informationDataLength = aes.decode(personalInformation, (short) 0, (short) informationDataLength, key, buffer,
				(short) 0);

		apdu.setOutgoingAndSend((short) 0, (short) informationDataLength);
	}

	private void normalizeData(byte[] data, short offset) {
		Util.arrayFillNonAtomic(data, offset, (short) (data.length - offset), (byte) 0x00);
	}

	private short getArrayLen(byte[] data) {
		short count = 0;
		for (short i = (short) (data.length - 1); i >= 0; i--) {
			if (data[i] != 0x00) {
				break;
			}
			count++;
		}
		return (short) (((short) data.length) - count);
	}

	private void getAvatar(APDU apdu) {
		if (avatar.length == 0) {
			ISOException.throwIt(ISO7816.SW_RECORD_NOT_FOUND);
		}
		
		short avtSize = aes.decode(avatar, (short) 0, sizeAvatar, key, avatarBuffer, (short) 0);
		avtSize = getArrayLen(avatarBuffer);

		short maxLength = apdu.setOutgoing();
		short length = 0;
		short pointer = 0;

		apdu.setOutgoingLength(avtSize);
		while (avtSize > 0) {
			length = getMin(avtSize, maxLength);
			apdu.sendBytesLong(avatarBuffer, pointer, length);
			avtSize -= length;
			pointer += length;
		}
	}
	
	private short getMin(short lengthOne, short lengthTwo) {
		if (lengthOne <= lengthTwo) {
			return lengthOne;
		}
		return lengthTwo;
	}

	// 00 03 05 09
	private void updateAvatar(byte[] buf, APDU apdu) {
		Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_EXT_CDATA, avatarBuffer, (short) 0, dataLen);
		sizeAvatar = dataLen;
		short paddedAvatar = aes.encode(avatarBuffer, (short) 0, dataLen, key, avatar);
		sizeAvatar = paddedAvatar;
		normalizeData(avatar, paddedAvatar);
	}

	private void verify(byte[] buf, APDU apdu) {
		byte[] bufApdu = apdu.getBuffer();
		byte offset = ISO7816.OFFSET_EXT_CDATA;
		short length = dataLen;
		if (match(buf, offset, length)) {
			return;
		}
		bufApdu[(short) 0] = getTryRemaining();
		apdu.setOutgoingAndSend((short) 0, (short) 1);
		ISOException.throwIt(ISO7816.SW_WRONG_DATA);
	}
	
	private void getTryRemaining(APDU apdu){
		byte[] buf = apdu.getBuffer();
		buf[(short) 0] = getTryRemaining();
		apdu.setOutgoingAndSend((short) 0, (short) 1);
	}

	private void create(byte[] buf, APDU apdu) throws ISOException {
		switch (buf[ISO7816.OFFSET_P1]) {
			case CITIZEN_INFORMATION:
				createInformation(buf, apdu);
				break;
			// 00 01 06 00
			case SIGNATURE:
				createSignature(buf, apdu);
				break;
			default:
				ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		}
	}

	// app --gui du lieu --> ma hoa ---> luu vao the
	public void createInformation(byte[] buf, APDU apdu) throws ISOException {
		try {
			byte[] apduBuf = apdu.getBuffer();
			if (dataLen == (byte) 0x00) {
				ISOException.throwIt(ISO7816.SW_DATA_INVALID);
			}
			short offset;
			short length;
			byte[] keyBuffer;
			
			// infor + createdAt + pin
			JCSystem.beginTransaction();

			length = dataLen;

			// Derive master PIN with PBKDF2
			offset = (short)(ISO7816.OFFSET_EXT_CDATA + dataLen - (short)6);
			RandomData rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
			rng.generateData(masterPinSalt, (short)0, SALT_LEN);
			byte[] masterPinDerived = JCSystem.makeTransientByteArray(PIN_DERIVED_LEN, JCSystem.CLEAR_ON_RESET);
			pbkdf2.deriveKey(
				buf,                    // password buffer (APDU)
				offset,                 // offset where PIN starts
				(short)6,               // length PIN (6)
				masterPinSalt,          // salt
				(short)0,               // salt offset
				SALT_LEN,               // salt length
				PBKDF2_ITERATIONS,      // iterations
				masterPinDerived,         // output
				(short)0,               // output offset
				PIN_DERIVED_LEN         // output length (16)
			);
			Util.arrayCopyNonAtomic(masterPinDerived, (short)0, masterPin, (short)0, PIN_DERIVED_LEN);

			// Derive user PIN with PBKDF2
			offset = (short)(offset - (short)6);
			rng = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
			rng.generateData(pinSalt, (short)0, SALT_LEN);
			byte[] userPinDerived = JCSystem.makeTransientByteArray(PIN_DERIVED_LEN, JCSystem.CLEAR_ON_RESET);
			pbkdf2.deriveKey(
				buf,                    // password buffer (APDU)
				offset,                 // offset where PIN starts
				(short)6,               // length PIN (6)
				pinSalt,                // salt
				(short)0,               // salt offset
				SALT_LEN,               // salt length
				PBKDF2_ITERATIONS,      // iterations
				userPinDerived,         // output
				(short)0,               // output offset
				PIN_DERIVED_LEN         // output length (16)
			);
			Util.arrayCopyNonAtomic(userPinDerived, (short)0, userPin, (short)0, PIN_DERIVED_LEN);
						
			// createdAt (createDate)
			offset = (short)(offset - (short)10);
			Util.arrayCopyNonAtomic(buf, offset, createDate, (short) 0, (short) 10);

			// random aes key for each card registration
			keyBuffer = JCSystem.makeTransientByteArray((short)16, JCSystem.CLEAR_ON_RESET);
			rng.generateData(keyBuffer, (short)0, (short)16);
					
			key.setKey(keyBuffer, (short) 0);
			informationDataLength = (short) (length - 22);

			// Get card ID
			offset = (short) ISO7816.OFFSET_EXT_CDATA; // offset C Ext data
			Util.arrayCopyNonAtomic(buf, offset, cardId, (short) 0, (short) 12);

			// personal information
			informationDataLength = aes.encode(buf, (short) (offset), (short) (length - 22), key, personalInformation);
			normalizeData(personalInformation, (short) (informationDataLength + 1));
			
			JCSystem.commitTransaction();
			
			// encrypt aes key
			userDerivedKey.setKey(userPinDerived, (short) 0);
			aes.encode(keyBuffer, (short) 0, (short) 16, userDerivedKey, wrappedUserAesKey);
			masterDerivedKey.setKey(masterPinDerived, (short) 0);
			aes.encode(keyBuffer, (short) 0, (short) 16, masterDerivedKey, wrappedMasterAesKey);
			
			KeyPair keyPair = RsaConfig.generateKeyPair();
			privateKey = (RSAPrivateKey) keyPair.getPrivate();
			publicKey = (RSAPublicKey) keyPair.getPublic();

			length = RsaConfig.serializePublicKey(publicKey, apduBuf, (short) 0);

			apdu.setOutgoingAndSend((short) 0, length);
		} catch (ISOException e) {
			throw e; 
		} catch (ArrayIndexOutOfBoundsException e) {
			ISOException.throwIt((short) 0x6F01); // Loi tr�n mang
		} catch (Exception e) {
			ISOException.throwIt((short) 0x6F02); // Loi logic/crypto khac
		}
	}

  	public byte getTryRemaining() {
		return tryRemaining;
	}

	private void createSignature(byte[] buffer, APDU apdu) throws ISOException {
		short length = dataLen;

		if (length == (byte) 0x00) {
			ISOException.throwIt(ISO7816.SW_DATA_INVALID);
		}

		signature.init(privateKey, Signature.MODE_SIGN);
		signature.sign(buffer, (short) ISO7816.OFFSET_EXT_CDATA, length, signatureBuf, (short) 0);
		apdu.setOutgoing();
		apdu.setOutgoingLength((short) signatureBuf.length);
		apdu.sendBytesLong(signatureBuf, (short) 0, (short) signatureBuf.length);
	}

	public static void install(byte[] bArray, short bOffset, byte bLength) {
		new CitizenCard().register(bArray, (short) (bOffset + 1), bArray[bOffset]);
	}

}
